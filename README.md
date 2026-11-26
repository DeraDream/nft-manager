# nft-manager

基于 nftables 的 SSH 端口转发管理器，提供 `nftm` 菜单管理 IPv4 TCP/UDP DNAT + SNAT、目标别名、NextTrace 和规则保活。

## 安装

```bash
curl -fsSL https://raw.githubusercontent.com/DeraDream/nft-manager/main/install.sh | sudo bash
```

或将仓库放在服务器上执行 `sudo bash nft.sh`，选择 `1) 安装`。安装后执行 `sudo nftm` 打开菜单。升级现有安装请使用菜单 `2)` 或离线更新，**不要执行卸载后重装**。

## 防火墙与规则持久化

- 本项目**不提供 Web 服务**，也不创建默认拒绝的入站防火墙；端口放行、安全组、SSH 端口均由管理员自行管理。
- 安装、添加、删除或切换转发时，只修改本项目的 `ip port_forward` 表；不执行 `nft flush ruleset`，不接管或改写 `/etc/nftables.conf`。
- 项目保活服务会在开机时加载转发表。如需由 `nftables.service` 独立加载，也可以自行在 `/etc/nftables.conf` 添加 `include "/etc/nftables.d/port-forward.conf"`。不要重复加载同一张表。
- 从旧版本升级时会停用本项目的 Web systemd 服务，移除可识别的项目专属 `inet nft_manager_firewall` 表及其配置文件。旧子用户管理不再提供；子用户规则仍在统一的转发配置中，SSH 菜单 `3)` 显示全部规则、原归属用户名和启用状态。**不会改动 UFW、iptables 或云安全组中已有的放行记录**；原先开放的 5555 端口请自行检查并关闭。
- 卸载只移除管理程序和服务，**保留**转发规则、主机列表、端口归属、历史流量文件及当前运行的转发表。卸载后重启可能不再自动加载转发，请自行配置持久化。

## 流量统计

转发表保留双向包/字节计数器。用于累计统计的 Python 后端仍以 `web_panel.py` 命名，但**不会作为 Web 服务启动**；重载规则前会将内核计数结算至 `/etc/nftables.d/web-stats.json`。读取失败时不重载规则，以免丢失尚未结算的计数。停止 Web 服务后不再每 10 秒采样，也不再自动执行原 Web 版的到期和配额策略；已暂停的规则保留暂停状态，可在 SSH 菜单 `9)` 手动启用。旧用户归属文件 `/etc/nftables.d/web-resource-owners.json` 仅用于显示归属，不再进行子用户权限或配额管理。升级时删除旧登录凭据 `web-auth.conf` 和旧子用户账号资料 `web-users.json`（其中包括密码哈希），但保留 `port-forward.conf`、`targets.conf`、归属映射与历史流量。

## 主要菜单

```text
1) 安装/卸载管理器
2) 更新脚本
3) 查看转发
4) 新增转发
5) 删除转发
6) 目标主机管理
7) 清空转发
8) 诊断
9) 启用/停用转发规则
10) 从 /root/nft-manager-main.zip 离线更新
11) NextTrace 管理
```

默认每条入口端口同时转发 TCP 和 UDP。仅支持 IPv4 地址或域名目标；域名由 nftables 加载规则时解析。规则文件：`/etc/nftables.d/port-forward.conf`。

## 验证

```bash
bash -n nft.sh
python3 -m unittest discover -s tests -v
```
