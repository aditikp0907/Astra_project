/**
 * Display helpers. ASTRA never turns unknown evidence into a value:
 * a missing field is shown as "Unknown", not as "No" or "Not listed".
 */

export const UNKNOWN = "Unknown";

export function kevLabel(value: boolean | null | undefined): string {
  if (value === true) return "Listed";
  if (value === false) return "Not listed";
  return UNKNOWN;
}

export function exposureLabel(value: boolean | null | undefined): string {
  if (value === true) return "Internet-facing";
  if (value === false) return "Internal";
  return UNKNOWN;
}

export function availabilityLabel(value: boolean | null | undefined): string {
  if (value === true) return "Available";
  if (value === false) return "Not available";
  return UNKNOWN;
}

export function levelLabel(value: string | null | undefined): string {
  if (!value || value.toLowerCase() === "unknown") return UNKNOWN;
  return value.charAt(0).toUpperCase() + value.slice(1).toLowerCase();
}

export function cvssLabel(value: number | null | undefined): string {
  return value === null || value === undefined ? UNKNOWN : value.toFixed(1);
}

export function epssLabel(value: number | null | undefined): string {
  if (value === null || value === undefined) return UNKNOWN;
  // EPSS is a probability: never round 0.99999 up to "100%".
  if (value >= 0.999) return ">99.9%";
  return `${(value * 100).toFixed(value < 0.01 ? 2 : 1)}%`;
}

export const FACTOR_LABELS: Record<string, string> = {
  technical_severity: "Technical severity",
  exploitation_likelihood: "Exploitation likelihood",
  exposure: "Exposure",
  business_impact: "Business impact",
};
