import Pusher from 'pusher-js'
const pusher = new Pusher(process.env.NEXT_PUBLIC_PUSHER_KEY, { cluster: 'eu' })
export const listen = (user) => pusher.subscribe(`user-${user.id}`)
