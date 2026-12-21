const { Server } = require('socket.io')
const io = new Server(3001)

io.on('connection', (socket) => {
  // the browser says which user it is
  socket.on('subscribe', ({ userId }) => {
    socket.join(`user:${userId}`)
  })
  socket.on('job:done', (job) => {
    io.emit('job:update', { userId: job.userId, title: job.title, status: 'completed' })
  })
})
