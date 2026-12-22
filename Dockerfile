# Aurora ID —— 零第三方依赖的 Node.js OAuth 2.0 / OIDC 服务
FROM node:22-alpine

WORKDIR /app

# 无第三方依赖：只需复制源码与静态资源
COPY package.json ./
COPY src ./src
COPY public ./public
COPY examples ./examples
COPY scripts ./scripts
COPY deploy ./deploy
COPY docs ./docs
COPY README.md README_EN.md CHANGELOG.md THIRD_PARTY_NOTICES.md LICENSE ./

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=4000

EXPOSE 4000

# 数据目录（db.json / signing-keys.json / seed.json / .mfa-key）建议挂载卷
# 同时把源码属主改为 node（宿主机上源码可能是 600 权限）
RUN mkdir -p /app/data && chown -R node:node /app
VOLUME ["/app/data"]

USER node
CMD ["node", "src/server.js"]
