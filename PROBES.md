# Agent 主动检测

在节点的 systemd 服务中设置环境变量后重新加载并重启服务。例如在 [Service] 段设置：

    Environment="MICLOUD_PROBES=entry=tcp://127.0.0.1:443,cert=tls://example.com:443,exit=https://example.com/health"

替换为自己管理的目标。每分钟检测一次，最多 8 项，每项超时 4 秒。名称限 24 位英文、数字、下划线和短横线。留空关闭。检测结果通过心跳展示在服务器详情，只上报名和结果。TCP 仅确认连通，TLS 校验证书并报告剩余天数，HTTPS 检测直连响应，不跟随重定向。检测失败不会自动停用节点。
