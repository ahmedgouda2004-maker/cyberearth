export interface Feed {
  /** id stored in source_feed; also the suffix of its interval setting (FEED_INTERVAL_<ID>) */
  id: string;
  label: string;
  /** minutes between successful runs unless FEED_INTERVAL_<ID> overrides it */
  defaultIntervalMinutes: number;
  /** env variable that must be set, if any */
  keyEnv?: string;
  hasKey: () => boolean;
  /** returns the number of new records */
  run: () => Promise<number>;
}
