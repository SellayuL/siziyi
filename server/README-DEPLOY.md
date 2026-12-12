# 四子弈 公网后端（Render 免费部署）

## 部署步骤
1. 打开 https://render.com 并用 GitHub 账号登录
2. 点 New → Web Service → 选择本仓库（siziyi）
3. Render 会自动读取根目录的 render.yaml（rootDir=server）
   如果没读到，手动设置：
   - Root Directory: `server`
   - Build Command: `npm install`
   - Start Command: `node server.js`
   - Instance Type: Free
4. 点 Create Web Service，等待约 2 分钟
5. 部署完成会给你一个地址，形如：`https://siziyi-api.onrender.com`
6. 把这个地址填进游戏的「远程联机 → 服务器地址」并保存

## 注意
- 免费实例 15 分钟无请求会休眠，首次访问需要 ~30 秒唤醒
- 免费实例的磁盘是临时的：云账号数据在重启/重新部署后会清空（房间数据本来就是临时的，不受影响）
- 本地开发仍可直接 `node server.js`（端口 8123）