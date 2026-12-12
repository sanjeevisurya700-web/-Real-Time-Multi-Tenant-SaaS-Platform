import mongoose from 'mongoose';
import { config } from './config.js';

let mem = null;

export async function connectDb(uri) {
  mongoose.set('strictQuery', true);
  let target = uri || config.mongoUri;
  if (config.useMemoryDb && !uri) {
    const { MongoMemoryServer } = await import('mongodb-memory-server');
    mem = await MongoMemoryServer.create();
    target = mem.getUri('tenantly');
    console.log('[db] using in-memory MongoDB (data is lost on exit)');
  }
  await mongoose.connect(target, { autoIndex: true });
  // Make sure unique / tenant indexes exist before serving traffic.
  await Promise.all(Object.values(mongoose.models).map((m) => m.init()));
  return mongoose.connection;
}

export async function disconnectDb() {
  await mongoose.disconnect();
  if (mem) await mem.stop();
  mem = null;
}
