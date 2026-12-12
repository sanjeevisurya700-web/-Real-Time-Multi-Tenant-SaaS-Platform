// Thin holder for the Socket.IO server so any service can emit without importing the HTTP layer.
// Rooms are named from VERIFIED server-side ids only; clients can never join rooms themselves.
let io = null;
export const setIO = (instance) => { io = instance; };
export const getIO = () => io;
export const emitToOrg = (orgId, event, payload) => io?.to(`org:${orgId}`).emit(event, payload);
export const emitToUser = (orgId, userId, event, payload) => io?.to(`org:${orgId}:user:${userId}`).emit(event, payload);
export const disconnectSession = (sid) => io?.in(`sid:${sid}`).disconnectSockets(true);
