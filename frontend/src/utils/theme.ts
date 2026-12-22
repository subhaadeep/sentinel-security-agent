export type ThemeChoice = 'system' | 'dark' | 'light'

const STORAGE_KEY = 'color-scheme'

export function getStoredTheme(): ThemeChoice {
  try {
    const v = localStorage.getItem(STORAGE_KEY)
    if (v === 'dark' || v === 'light') return v
  } catch {
    // ignore storage errors
  }
  return 'system'
}

export function getSystemTheme(): 'dark' | 'light' {
  if (typeof window === 'undefined') return 'dark'
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function getEffectiveTheme(choice: ThemeChoice): 'dark' | 'light' {
  return choice === 'system' ? getSystemTheme() : choice
}

export function applyTheme(choice: ThemeChoice): void {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')
  try {
    if (choice === 'system') {
      localStorage.removeItem(STORAGE_KEY)
    } else {
      localStorage.setItem(STORAGE_KEY, choice)
    }
  } catch {
    // still apply visually even if localStorage is blocked
  }
  if (meta) {
    meta.content = choice === 'system' ? 'light dark' : choice
  }
}

/** Two-state toggle logic following Modern Web Guidance dark-mode-toggle:
 * switches to opposite of currently rendered scheme; clears storage when returning to system.
 */
export function toggleTwoStateTheme(): ThemeChoice {
  const currentRendered = getEffectiveTheme(getStoredTheme())
  const target: 'dark' | 'light' = currentRendered === 'dark' ? 'light' : 'dark'
  const systemPref = getSystemTheme()
  const nextChoice: ThemeChoice = target === systemPref ? 'system' : target
  applyTheme(nextChoice)
  return nextChoice
}
