// Deliberately broken test app: chat with no report or block, sign-up with no deletion, social login without Apple.
import { supabase } from './supabase';
export async function join(email: string, password: string) { return supabase.auth.signUp({ email, password }); }
export async function google() { return supabase.auth.signInWithOAuth({ provider: 'google' }); }
export function ChatScreen() { const messages = []; return null; }
