# 贡献指南

感谢你关注 Aurora ID！本项目为教学参考项目，零第三方依赖、使用简体中文沟通。

## 开发环境
- Node.js >= 22（推荐 v24），无需 npm install
- 克隆后运行 `npm run seed && npm start` 即可启动

## 代码风格
- ESM 模块，2 空格缩进，分号结尾
- 不引入第三方依赖；只用 `node:` 内置模块
- 所有注释、UI 文案与文档使用简体中文

## 测试要求
- 修改实现后必须运行 `npm test` 与 `npm run test:rp`
- 新增功能请补充 `test/*.test.js` 测试用例
- 测试必须使用临时数据目录与随机端口，不污染 `data/`

## 提交规范
使用 Conventional Commits：`feat:`、`fix:`、`docs:`、`test:`、`chore:`、`refactor:`。

## PR 流程
1. Fork 仓库并创建功能分支
2. 提交前运行全量测试
3. 提交 PR 并说明改动动机与测试情况
4. 保持单一职责，避免大而全的 PR
