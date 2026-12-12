interface ImportMeta {
  glob<T = string>(
    pattern: string,
    options?: { query?: string; import?: string; eager?: boolean },
  ): Record<string, T>;
  env?: { DEV?: boolean };
}
