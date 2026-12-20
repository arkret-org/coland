# coland

[项目说明](README.md)

## 容器镜像

首次稳定发布前或跟踪 `main` 时，请用 `docker pull ghcr.io/arkret-org/coland:edge`（也可用 `:main`）。
只有 GitHub 当前 Latest 同时是最高稳定版时，发布流程才会更新 `:latest`。
生产部署请使用发布说明中的 `ghcr.io/arkret-org/coland@sha256:<digest>`。
[标签表、双仓库发布与令牌轮换](docs/container-images.zh.md)

## 本地启动

Coland 以 PostgreSQL 持久化权威提交、事件和投递状态。准备独立数据库，设置 `DATABASE_URL`，
在本地开发环境中显式设置 `COLAND_DEVELOPMENT_MODE=true`。首次启动前按
[配置说明](README.md) 配置持久密钥和服务身份。运行 `cargo run -p coland --bin coland`。
只有首次初始化时才启用 `COLAND_FIRST_PROVISIONING=true`。布尔配置仅接受 `true` 和 `false`。

## 架构

`coland` 负责装配和后台任务，`coland-http` 负责路由和协议校验，
`coland-services` 编排业务操作，`coland-domain` 维护投影规则。
`coland-storage` 定义持久化接口，`coland-storage-postgres` 提供数据库实现。
多副本共享同一逻辑数据库，跨进程订阅通知由 PostgreSQL 转发。
详见[架构文档](docs/architecture.md)。
