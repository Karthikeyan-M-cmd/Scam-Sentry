import { initializeApp, getApps, type FirebaseApp, type FirebaseOptions } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  type Auth,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'];

function getValidFirebaseConfig(): FirebaseOptions | null {
  const raw = (firebaseConfig ?? {}) as Record<string, unknown>;
  const apiKey = typeof raw.apiKey === 'string' ? raw.apiKey.trim() : '';
  const projectId = typeof raw.projectId === 'string' ? raw.projectId.trim() : '';
  const authDomain = typeof raw.authDomain === 'string' ? raw.authDomain.trim() : '';

  if (
    !apiKey ||
    !projectId ||
    !authDomain ||
    projectId === 'remixed-project-id' ||
    projectId.includes('remixed') ||
    apiKey.includes('remixed') ||
    apiKey.startsWith('YOUR_')
  ) {
    return null;
  }

  return raw as FirebaseOptions;
}

let cachedAuth: Auth | null | undefined;

function getFirebaseAuth(): Auth | null {
  if (cachedAuth !== undefined) {
    return cachedAuth;
  }

  const config = getValidFirebaseConfig();
  if (!config) {
    cachedAuth = null;
    return null;
  }

  try {
    const app: FirebaseApp = getApps().length > 0 ? getApps()[0] : initializeApp(config);
    cachedAuth = getAuth(app);
    return cachedAuth;
  } catch {
    cachedAuth = null;
    return null;
  }
}

function createGoogleProvider(): GoogleAuthProvider {
  const provider = new GoogleAuthProvider();
  for (const scope of GMAIL_SCOPES) {
    provider.addScope(scope);
  }
  return provider;
}

let isSigningIn = false;
// In-memory only access token caching (never persisted in localStorage/sessionStorage)
let cachedAccessToken: string | null = null;

export function isGmailAuthConfigured(): boolean {
  return getFirebaseAuth() !== null;
}

export function initGmailAuth(
  onAuthSuccess?: (user: User, token: string) => void,
  onAuthCleared?: () => void
) {
  const auth = getFirebaseAuth();
  if (!auth) {
    cachedAccessToken = null;
    onAuthCleared?.();
    return () => {};
  }

  return onAuthStateChanged(auth, (user) => {
    if (user && cachedAccessToken) {
      onAuthSuccess?.(user, cachedAccessToken);
    } else if (!isSigningIn) {
      cachedAccessToken = null;
      onAuthCleared?.();
    }
  });
}

export async function signInWithGmail(): Promise<{ user: User; accessToken: string }> {
  const auth = getFirebaseAuth();
  if (!auth) {
    throw new Error(
      'Gmail OAuth is not configured for this remixed app yet. Ask the assistant to configure Google Workspace Gmail access.'
    );
  }

  try {
    isSigningIn = true;
    const result = await signInWithPopup(auth, createGoogleProvider());
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Could not obtain a Gmail access token. Please grant email read permission.');
    }
    cachedAccessToken = credential.accessToken;
    return { user: result.user, accessToken: cachedAccessToken };
  } finally {
    isSigningIn = false;
  }
}

export function getGmailAccessToken(): string | null {
  return cachedAccessToken;
}

export async function signOutGmail(): Promise<void> {
  cachedAccessToken = null;
  const auth = getFirebaseAuth();
  if (auth) {
    await auth.signOut();
  }
}
