import { useEffect, useState } from "react";

export type Theme = "dark" | "light";

const STORAGE_KEY = "astra-theme";

function initialTheme(): Theme {
  // index.html sets data-theme before React loads; reuse it.
  const applied = document.documentElement.dataset.theme;
  if (applied === "light" || applied === "dark") return applied;

  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Storage can be unavailable (private mode); fall through.
  }

  return "light";
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(initialTheme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    // Browser chrome (mobile address bar) follows the theme too.
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", theme === "dark" ? "#070b16" : "#e7ebf1");
    try {
      localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // Theme still applies for this session.
    }
  }, [theme]);

  return {
    theme,
    setTheme,
    toggleTheme: () =>
      setTheme((current) => (current === "dark" ? "light" : "dark")),
  };
}
