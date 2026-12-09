FROM node:22-slim
WORKDIR /app
ENV NODE_ENV=production
COPY package*.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY migrations ./migrations
COPY public ./public
COPY extension ./extension
USER node
EXPOSE 3000
CMD ["node", "src/server.js"]
