package geodata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

// A single database is authoritative for both kernels. Only generate the SRS
// files in use. Existing files without our ownership marker are operator-owned.
type GroupSource struct {
	dir  string
	sing bool
	url  string
}

func NewGroupSource(dir string, sing bool) *GroupSource {
	return &GroupSource{dir: filepath.Clean(dir), sing: sing, url: xrayGeoSiteURL}
}

type directory struct {
	sync.Mutex
	users map[*GroupSource][]string
	// Reuse a verified snapshot across consumers without retaining the full database.
	verified string
}

var directories sync.Map

func (s *GroupSource) shared() *directory {
	v, _ := directories.LoadOrStore(s.dir, &directory{users: make(map[*GroupSource][]string)})
	return v.(*directory)
}
func (s *GroupSource) Close() {
	d := s.shared()
	d.Lock()
	defer d.Unlock()
	delete(d.users, s)
	if len(d.users) == 0 {
		d.verified = ""
	}
}

var safeCategory = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

const updateInterval = 24 * time.Hour

func managed(path string) bool {
	_, err := os.Stat(path + ".xboard")
	return err == nil
}
func localOnly(path string) bool {
	_, err := os.Stat(path)
	return err == nil && !managed(path)
}

func storeFile(path string, data []byte) error {
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(data, current) {
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rules-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if !managed(path) {
		if err := os.WriteFile(path+".xboard", []byte("Managed by miCloud Node. Remove this marker to pin the file.\n"), 0600); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}
func (s *GroupSource) download(ctx context.Context) ([]byte, error) {
	data, err := downloadDatabase(ctx, s.url)
	if err == nil || ctx.Err() != nil || s.url != xrayGeoSiteURL {
		return data, err
	}
	// MetaCubeX also publishes its release branch via jsDelivr.
	data, mirrorErr := downloadDatabase(ctx, "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat")
	if mirrorErr != nil {
		return nil, fmt.Errorf("geosite download failed: %v; mirror: %w", err, mirrorErr)
	}
	return data, nil
}
func downloadDatabase(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("geosite download: %s", resp.Status)
	}
	const limit = 64 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("geosite file exceeds 64 MiB")
	}
	return data, nil
}

// Sync registers a snapshot. Refresh runs in the background and must not
// re-register a stale snapshot after a config change.
func (s *GroupSource) Sync(ctx context.Context, names []string, refresh bool) (string, error) {
	d := s.shared()
	d.Lock()
	defer d.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if refresh && !slices.Equal(d.users[s], names) {
		return "", nil
	}
	if len(names) == 0 {
		delete(d.users, s)
		return "", nil
	}
	if err := os.MkdirAll(s.dir, 0755); err != nil {
		return "", err
	}
	for _, name := range names {
		if !safeCategory.MatchString(name) {
			return "", fmt.Errorf("invalid category %q", name)
		}
	}
	// Validate a release against all current users of the directory. A local
	// SRS overrides only that sing-box consumer, never Xray.
	needed := map[string]bool{}
	register := func(owner *GroupSource, list []string) {
		for _, name := range list {
			if owner.sing && localOnly(filepath.Join(s.dir, name+".srs")) {
				continue
			}
			needed[name] = needed[name] || owner.sing
		}
	}
	for owner, list := range d.users {
		if owner != s {
			register(owner, list)
		}
	}
	register(s, names)
	db := filepath.Join(s.dir, "geosite.dat")
	var data []byte

	if len(needed) > 0 {
		info, err := os.Stat(db)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		fetch := info == nil || (refresh && managed(db) && time.Since(info.ModTime()) >= updateInterval)
		if fetch {
			data, err = s.download(ctx)
		} else {
			data, err = os.ReadFile(db)
		}
		if err != nil {
			return "", err
		}
		key := snapshotKey(data, needed, s.dir)
		if info == nil || d.verified != key {
			compiled, err := compileSites(data, needed)
			if err != nil {
				return "", err
			}
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if fetch {
				if err := storeFile(db, data); err != nil {
					return "", err
				}
			}
			for name, b := range compiled {
				if err := storeFile(filepath.Join(s.dir, name+".srs"), b); err != nil {
					return "", err
				}
			}
			d.verified = snapshotKey(data, needed, s.dir)
		}
		if fetch {
			now := time.Now()
			if err := os.Chtimes(db, now, now); err != nil {
				return "", err
			}

		}
	}
	hash := sha256.New()
	if s.sing {
		for _, name := range names {
			b, err := os.ReadFile(filepath.Join(s.dir, name+".srs"))
			if err != nil {
				return "", err
			}
			hash.Write(b)
		}
	} else {
		hash.Write(data)
	}
	d.users[s] = append([]string(nil), names...)
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func snapshotKey(data []byte, needed map[string]bool, dir string) string {
	keys := make([]string, 0, len(needed))
	for name, generate := range needed {
		key := name
		if generate {
			info, err := os.Stat(filepath.Join(dir, name+".srs"))
			if err != nil {
				key += ":missing"
			} else {
				key += fmt.Sprintf(":%d:%d", info.Size(), info.ModTime().UnixNano())
			}
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return fmt.Sprintf("%x/%s", sha256.Sum256(data), strings.Join(keys, ","))
}

func compileSites(data []byte, needed map[string]bool) (map[string][]byte, error) {
	var list geodata.GeoSiteList
	if err := proto.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("decode geosite.dat: %w", err)
	}
	sites := map[string]*geodata.GeoSite{}
	for _, site := range list.Entry {
		key := strings.ToLower(site.Code)
		if _, ok := needed[key]; ok {
			sites[key] = site
		}
	}
	out := map[string][]byte{}
	for name, generate := range needed {
		site := sites[name]
		if site == nil || len(site.Domain) == 0 {
			return nil, fmt.Errorf("geosite.dat: missing or empty category %q", name)
		}
		var rule option.DefaultHeadlessRule
		for _, domain := range site.Domain {
			value := domain.Value
			if value == "" {
				return nil, fmt.Errorf("empty domain in %s", name)
			}
			switch domain.Type {
			case geodata.Domain_Full:
				rule.Domain = append(rule.Domain, value)
			case geodata.Domain_Domain:
				rule.DomainSuffix = append(rule.DomainSuffix, value)
			case geodata.Domain_Substr:
				rule.DomainKeyword = append(rule.DomainKeyword, value)
			case geodata.Domain_Regex:
				if _, err := regexp.Compile(value); err != nil {
					return nil, fmt.Errorf("invalid regexp in %s: %w", name, err)
				}
				rule.DomainRegex = append(rule.DomainRegex, value)
			default:
				return nil, fmt.Errorf("unsupported domain type in %s", name)
			}
		}
		if !generate {
			continue
		}
		var buf bytes.Buffer
		rs := option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: C.RuleTypeDefault, DefaultOptions: rule}}}
		if err := srs.Write(&buf, rs, C.RuleSetVersion2); err != nil {
			return nil, fmt.Errorf("compile %s: %w", name, err)
		}
		out[name] = buf.Bytes()
	}
	return out, nil
}
