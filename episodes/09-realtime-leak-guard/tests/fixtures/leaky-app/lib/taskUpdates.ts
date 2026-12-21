import { createClient } from '@supabase/supabase-js'

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!)

// Live "your AI task finished" updates. The user id in the topic looks private. It is not.
export function watchMyTasks(userId: string, onUpdate: (p: unknown) => void) {
  return supabase
    .channel(`tasks:${userId}`)
    .on('broadcast', { event: 'task_update' }, ({ payload }) => onUpdate(payload))
    .subscribe()
}

export function watchChat(chat: { id: string; title: string }) {
  return supabase.channel(`chat:${chat.title}`).on('broadcast', { event: 'msg' }, () => {}).subscribe()
}

export function watchMessages(userId: string) {
  return supabase
    .channel('messages-feed')
    .on('postgres_changes', { event: '*', schema: 'public', table: 'messages', filter: `user_id=eq.${userId}` }, () => {})
    .subscribe()
}
