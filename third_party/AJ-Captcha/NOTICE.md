# AJ-Captcha 第三方声明

本项目滑块验证码组件的**外观布局与交互设计**参考并改编自以下开源项目：

- 项目：AJ-Captcha（anji-plus/captcha）V1.4.0
- 仓库：<https://github.com/anji-plus/captcha>
- 版权：Copyright © 2018 anji-plus 安吉加加信息技术有限公司 <http://www.anji-plus.com>
- 许可：Apache License 2.0（全文见同目录 [LICENSE](LICENSE)）

## 参考/改编的部分

- `view/vue/src/components/verifition/Verify.vue` 与 `Verify/VerifySlide.vue`（Apache-2.0）：
  卡片头部（“请完成安全验证”）、背景图 + 拼图缺口 + 可拖动拼图块、滑块轨道与填充、成功/失败提示条与配色反馈、刷新重试等。
- 我们以**原生 JavaScript / CSS 重写**了上述界面（未引入 Vue、jQuery、axios、crypto-js、iconfont 等依赖），并按 Aurora ID 视觉规范重新配色与布局。

## 主要修改（Apache-2.0 第 4(b) 条要求的修改说明）

1. 使用原生 JS + CSS 重写组件，不依赖 Vue/axios/crypto-js；样式集中在 `public/captcha.css`，脚本集中在 `public/captcha.js`（`examples/test-app/public/` 下为同步副本）。
2. 采用 Aurora ID 品牌配色（主色 #1a73e8）、圆角、阴影与动效体系；新增卡片入场、拼图悬浮、缺口呼吸、箭头引导、接近缺口时的高亮提示、成功彩带与脉冲环、失败抖动、刷新旋转等动画。
3. 适配本项目现有服务端协议（`GET /captcha/challenge` 与 `POST /captcha/verify`，使用 keyId/keySecret 验证器）；**未使用** AJ-Captcha 的 Java 后端、AES 加密 pointJson 与 token 二次校验实现。
4. 使用本项目自有 320×160 背景图（`public/captcha/`）；缺口形状与位置由服务端随机生成，未使用 AJ-Captcha 的图片素材。

## 许可说明

- 改编后的验证码前端文件（`public/captcha.js`、`public/captcha.css` 及其在 `examples/test-app/public/` 的同步副本）保留 Apache License 2.0 的版权与许可声明，并同时受 Apache License 2.0 约束。
- 本项目其余原创部分仍按 CC BY-NC-SA 4.0 发布（见根目录 [LICENSE](../../LICENSE) 与 [NOTICE](../../NOTICE)）。
