const { Server } = require('socket.io')
const { verifySession, canJoinChat } = require('./auth')
const io = new Server(3001)

io.use(async (socket, next) => {
  const user = await verifySession(socket.handshake.auth.token)
  if (!user) return next(new Error('unauthorized'))
  socket.data.user = user
  next()
})

io.on('connection', (socket) => {
  socket.join(`user:${socket.data.user.id}`)
  socket.on('chat:open', async ({ chatId }) => {
    if (!(await canJoinChat(socket.data.user.id, chatId))) return
    socket.join(`chat:${chatId}`)
  })
  socket.on('job:done', (job) => {
    io.to(`user:${socket.data.user.id}`).emit('job:update', { status: 'completed' })
  })
})
