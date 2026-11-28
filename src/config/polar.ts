export const POLAR_API_BASE =
  process.env.AUDITDECK_POLAR_API_BASE || "https://api.polar.sh";

export const DEFAULT_POLAR_ORG_ID =
  process.env.AUDITDECK_POLAR_ORG_ID || "39f0b7ec-7230-4e14-8c05-f3dacb9b49c1";

export const DEFAULT_POLAR_PRO_CHECKOUT_URL =
  process.env.AUDITDECK_POLAR_PRO_CHECKOUT_URL ||
  "https://buy.polar.sh/polar_cl_ZRLokSvuP7MotMoiBE87tZgbO22LNIywhvhKW0RVv95";

export const DEFAULT_POLAR_AGENCY_CHECKOUT_URL =
  process.env.AUDITDECK_POLAR_AGENCY_CHECKOUT_URL ||
  "https://buy.polar.sh/polar_cl_n0PymyNF5am2jVj8kTEUYJI4aA7MWDnLKpZez0tcskm";

export const PRO_PRICE_USD = 29;
export const AGENCY_PRICE_USD = 69;

export function getPolarConfig(): {
  apiBase: string;
  organizationId: string;
  proCheckoutUrl: string;
  agencyCheckoutUrl: string;
} {
  return {
    apiBase: process.env.AUDITDECK_POLAR_API_BASE || POLAR_API_BASE,
    organizationId: process.env.AUDITDECK_POLAR_ORG_ID || DEFAULT_POLAR_ORG_ID,
    proCheckoutUrl:
      process.env.AUDITDECK_POLAR_PRO_CHECKOUT_URL || DEFAULT_POLAR_PRO_CHECKOUT_URL,
    agencyCheckoutUrl:
      process.env.AUDITDECK_POLAR_AGENCY_CHECKOUT_URL || DEFAULT_POLAR_AGENCY_CHECKOUT_URL,
  };
}
