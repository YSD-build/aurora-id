# SPA 示例（纯前端 PKCE）

零依赖单页示例：`index.html` + `app.js` + `style.css`，用浏览器原生 crypto.subtle 实现 PKCE S256。

## 运行
在项目根目录：`python3 -m http.server 4300 --directory examples/spa`，然后打开 <http://localhost:4300>。

## 前提
需在开发者控制台为客户端登记 `http://localhost:4300/` 为回调地址；示例客户端需为 public（无密钥）或演示用途。

## 警告
⚠️ 这是教学示例：前端不能保管 client_secret，也不能可靠验签 ID Token。生产环境必须由后端完成令牌交换与签名校验。
