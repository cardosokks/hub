FROM node:22-alpine
WORKDIR /app
COPY package.json server.js ./
ENV PORT=3000 DATA_FILE=/data/data.json
EXPOSE 3000
CMD ["node", "server.js"]
