# nat/web/static/ —— 前端（原生，无构建）

| 文件 | 说明 |
| --- | --- |
| `index.html` | 顶栏 + 四个 tab：故障分析 / 命令校验 / 模型设置 / 自检 |
| `app.js` | 事件绑定、上传预校验（仅 `.json`、≤5MB、JSON.parse）、渲染、复制、保存 |
| `style.css` | 浅色中性主题，CSS 变量；≤720px 响应式 |

## 硬约束

服务端下发了 `Content-Security-Policy: default-src 'self'`，因此：

- **不要**写内联 `<script>`、内联 `style=`、`onclick=` 这类属性；
- **不要**引 CDN / 外部字体 / 外部图片；
- 所有资源通过 `/static/...` 相对路径引用。

## 约定

- 文本一律 `textContent` 或 `escapeHtml` 后再插入，避免把告警标题/设备名当 HTML 执行
  （告警内容来自外部，属于不可信数据）。
- 页面只展示，不生成命令、不调用任何设备接口；安全结论以后端 `safecheck` 为准。
- 新增 tab：在 `index.html` 加 `.tab` 与对应 `.panel`，在 `app.js` 顶部的 tab 绑定里加
  名称，再补一个 `renderXxx` 函数；保持与其他页一致的空状态与错误提示。
- 修改后无需构建，刷新页面即可；服务端带 `Cache-Control: no-store`。