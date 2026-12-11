"use client";

import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import enMessages from "@/locales/en.json";

export type LocaleMessages = typeof enMessages;

type DotNestedKeys<T> = T extends object
  ? {
      [K in keyof T & string]: T[K] extends object
        ? `${K}.${DotNestedKeys<T[K]>}`
        : K;
    }[keyof T & string]
  : never;

export type TranslationKey = DotNestedKeys<LocaleMessages>;

export interface LocalePack {
  code: string;
  nativeName: string;
  englishName: string;
  fileName: string;
  direction: "ltr" | "rtl";
  messages: Record<string, unknown>;
}

/**
 * Extensible Language Pack Registry.
 * To add Azerbaijani (az.json), Turkish (tr.json), or any future locale:
 *   1. Add `src/locales/az.json` mirroring keys in `src/locales/en.json`
 *   2. Import and register it in `BASE_LOCALE_REGISTRY` below (or call `registerLocalePack`).
 */
export const BASE_LOCALE_REGISTRY: Record<string, LocalePack> = {
  en: {
    code: "en",
    nativeName: "English",
    englishName: "English",
    fileName: "en.json",
    direction: "ltr",
    messages: enMessages as Record<string, unknown>,
  },
};

const STORAGE_KEY = "oxhunter_locale";

function resolvePath(obj: Record<string, unknown>, path: string): string | undefined {
  const segments = path.split(".");
  let current: unknown = obj;
  for (const segment of segments) {
    if (current && typeof current === "object" && segment in (current as Record<string, unknown>)) {
      current = (current as Record<string, unknown>)[segment];
    } else {
      return undefined;
    }
  }
  return typeof current === "string" ? current : undefined;
}

function interpolate(template: string, params?: Record<string, string | number>): string {
  if (!params) return template;
  return template.replace(/\{\{(\w+)\}\}/g, (_, token: string) => {
    const value = params[token];
    return value !== undefined ? String(value) : `{{${token}}}`;
  });
}

export function countLeafKeys(obj: Record<string, unknown>): number {
  let total = 0;
  for (const value of Object.values(obj)) {
    if (value && typeof value === "object" && !Array.isArray(value)) {
      total += countLeafKeys(value as Record<string, unknown>);
    } else if (typeof value === "string") {
      total += 1;
    }
  }
  return total;
}

interface I18nContextValue {
  locale: string;
  setLocale: (code: string) => void;
  availableLocales: LocalePack[];
  registerLocalePack: (pack: LocalePack) => void;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  tDynamic: (key: string, params?: Record<string, string | number>) => string;
  activeKeyCount: number;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [registry, setRegistry] = useState<Record<string, LocalePack>>(BASE_LOCALE_REGISTRY);
  const [locale, setLocaleState] = useState<string>("en");

  useEffect(() => {
    try {
      const stored = window.localStorage.getItem(STORAGE_KEY);
      if (stored && registry[stored]) {
        setLocaleState(stored);
      }
    } catch {
      // Ignore storage access errors in restricted environments
    }
  }, [registry]);

  const setLocale = useCallback(
    (code: string) => {
      if (!registry[code]) return;
      setLocaleState(code);
      try {
        window.localStorage.setItem(STORAGE_KEY, code);
      } catch {
        // Ignore storage write errors
      }
      if (typeof document !== "undefined") {
        document.documentElement.lang = code;
        document.documentElement.dir = registry[code].direction;
      }
    },
    [registry]
  );

  const registerLocalePack = useCallback((pack: LocalePack) => {
    setRegistry((prev) => ({ ...prev, [pack.code]: pack }));
    setLocaleState(pack.code);
    try {
      window.localStorage.setItem(STORAGE_KEY, pack.code);
    } catch {
      // Ignore storage write errors
    }
  }, []);

  const tDynamic = useCallback(
    (key: string, params?: Record<string, string | number>): string => {
      const activePack = registry[locale] ?? registry.en;
      const resolved =
        resolvePath(activePack.messages, key) ??
        resolvePath(registry.en.messages, key) ??
        key;
      return interpolate(resolved, params);
    },
    [locale, registry]
  );

  const t = useCallback(
    (key: TranslationKey, params?: Record<string, string | number>): string =>
      tDynamic(key, params),
    [tDynamic]
  );

  const availableLocales = useMemo(() => Object.values(registry), [registry]);

  const activeKeyCount = useMemo(() => {
    const activePack = registry[locale] ?? registry.en;
    return countLeafKeys(activePack.messages);
  }, [locale, registry]);

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      setLocale,
      availableLocales,
      registerLocalePack,
      t,
      tDynamic,
      activeKeyCount,
    }),
    [locale, setLocale, availableLocales, registerLocalePack, t, tDynamic, activeKeyCount]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return ctx;
}
