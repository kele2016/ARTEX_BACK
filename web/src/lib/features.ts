/** 是否启用在线检查更新（GitHub Releases）。
 *
 * 置 false 后：顶栏不再显示更新徽章，设置页「版本与更新」卡片不再请求 GitHub、
 * 隐藏检查/更新/回滚按钮，只显示当前版本（来自 /api/health）。
 *
 * 适用场景：内网/离线部署，或基于本仓库做二次开发——避免一键更新把本地改动
 * 覆盖成上游版本。恢复功能只需改回 true 并重新构建前端。
 */
export const UPDATE_CHECK_ENABLED = false;
