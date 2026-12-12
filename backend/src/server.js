import http from 'node:http';
import { config } from './config.js';
import { createApp } from './app.js';
import { connectDb, disconnectDb } from './db.js';
import { attachSocket } from './socket.js';
import { seedDemo } from './seed.js';

await connectDb();
if (config.seedDemo) await seedDemo();

const app = createApp();
const server = http.createServer(app);
attachSocket(server);
server.listen(config.port, () => {
  console.log(`[api] listening on http://localhost:${config.port}  (env=${config.env}${config.demoMode ? ', DEMO_MODE' : ''})`);
});

const shutdown = async () => { server.close(); await disconnectDb(); process.exit(0); };
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
