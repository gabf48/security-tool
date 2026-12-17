// AuthContext.js - Global auth state management
import { supabase, getSession, getUser, getProfile, onAuthStateChange, signOut } from './supabase.js';

let currentUser = null;
let currentSession = null;
let currentProfile = null;
let listeners = [];

// Admin = role 'admin' in profiles, or one of these owner accounts
// (fallback so the app owner never loses the dashboard if the profile query fails)
const ADMIN_EMAILS = ['gabf48@gmail.com'];

function computeIsAdmin() {
  return currentProfile?.role === 'admin'
    || ADMIN_EMAILS.includes((currentUser?.email || '').toLowerCase());
}

function notifyListeners() {
  listeners.forEach(cb => cb({
    user: currentUser,
    session: currentSession,
    profile: currentProfile,
    isAuthenticated: !!currentUser,
    isAdmin: computeIsAdmin(),
  }));
}

export async function initAuth() {
  const session = await getSession();
  if (session) {
    currentSession = session;
    currentUser = session.user;
    const profile = await getProfile(currentUser.id).catch(() => null);
    currentProfile = profile;
  }
  notifyListeners();

  // Listen for auth changes
  const { data: { subscription } } = onAuthStateChange(async (event, session) => {
    console.log('Auth state changed:', event, session?.user?.email);
    currentSession = session;
    currentUser = session?.user ?? null;

    if (currentUser) {
      currentProfile = await getProfile(currentUser.id).catch(() => null);
    } else {
      currentProfile = null;
    }
    notifyListeners();
  });

  return () => subscription.unsubscribe();
}

export function subscribe(listener) {
  listeners.push(listener);
  // Immediately notify with current state
  listener({
    user: currentUser,
    session: currentSession,
    profile: currentProfile,
    isAuthenticated: !!currentUser,
    isAdmin: computeIsAdmin(),
  });
  return () => {
    listeners = listeners.filter(l => l !== listener);
  };
}

export function getAuthState() {
  return {
    user: currentUser,
    session: currentSession,
    profile: currentProfile,
    isAuthenticated: !!currentUser,
    isAdmin: computeIsAdmin(),
  };
}

export async function logout() {
  await signOut();
  currentUser = null;
  currentSession = null;
  currentProfile = null;
  notifyListeners();
}

export async function refreshProfile() {
  if (currentUser) {
    currentProfile = await getProfile(currentUser.id).catch(() => null);
    notifyListeners();
  }
}