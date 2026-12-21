import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = 'https://exihlguqhxdnegbbnmww.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImV4aWhsZ3VxaHhkbmVnYmJubXd3Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzA5OTU5MzgsImV4cCI6MjA4NjU3MTkzOH0.Hwv-qsO9Y5lXAI7YweFFc1BWhJMICPe9ELib7aFrJY4';

export const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: {
    persistSession: true,
    autoRefreshToken: true,
    detectSessionInUrl: true,
  },
});

// Auth helpers
export async function signIn(email, password) {
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) throw error;
  return data;
}

export async function signUp(email, password) {
  const { data, error } = await supabase.auth.signUp({ email, password });
  if (error) throw error;
  return data;
}

export async function signOut() {
  const { error } = await supabase.auth.signOut();
  if (error) throw error;
}

export async function getSession() {
  const { data: { session } } = await supabase.auth.getSession();
  return session;
}

export async function getUser() {
  const { data: { user } } = await supabase.auth.getUser();
  return user;
}

export function onAuthStateChange(callback) {
  return supabase.auth.onAuthStateChange(callback);
}

// Scan helpers
export async function saveScan(scanData) {
  const { data, error } = await supabase
    .from('scans')
    .insert(scanData)
    .select();
  if (error) throw error;
  return data;
}

export async function getMyScans() {
  const { data, error } = await supabase
    .from('scans')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(100);
  if (error) throw error;
  return data;
}

export async function getAllScans() {
  const { data, error } = await supabase
    .from('scans')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(500);
  if (error) throw error;
  return data;
}

export async function getAllUsers() {
  const { data, error } = await supabase
    .from('profiles')
    .select('id, email, role, is_active, created_at, last_sign_in_at')
    .order('created_at', { ascending: false });
  if (error) throw error;
  return data;
}

// Support reports — a client flags their latest scan so the developer reviews it.
// Goes through a SECURITY DEFINER RPC so the user id comes from the JWT session.
export async function submitSupportReport({ scanCreatedAt, computerName, score }) {
  const { data, error } = await supabase.rpc('submit_support_report', {
    p_scan_created_at: scanCreatedAt,
    p_computer_name: computerName,
    p_score: score,
  });
  if (error) throw error;
  return data;
}

export async function getSupportReports() {
  const { data, error } = await supabase
    .from('support_reports')
    .select('*')
    .order('created_at', { ascending: false })
    .limit(200);
  if (error) throw error;
  return data;
}

export async function resolveSupportReport(id) {
  const { error } = await supabase
    .from('support_reports')
    .update({ resolved: true })
    .eq('id', id);
  if (error) throw error;
}

export async function getProfile(userId) {
  const { data, error } = await supabase
    .from('profiles')
    .select('*')
    .eq('id', userId)
    .single();
  if (error) throw error;
  return data;
}