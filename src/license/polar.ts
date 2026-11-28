import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { getPolarConfig } from "../config/polar.js";
import type { LicenseState } from "../types.js";

const OFFLINE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

export function getAuditDeckHome(): string {
  const dir = process.env.AUDITDECK_HOME || path.join(os.homedir(), ".auditdeck");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function getLicensePath(): string {
  return path.join(getAuditDeckHome(), "license.json");
}

function saveLicenseState(state: LicenseState): void {
  fs.writeFileSync(getLicensePath(), JSON.stringify(state, null, 2), { mode: 0o600 });
}

export function getLocalLicenseState(): LicenseState {
  const fp = getLicensePath();
  if (!fs.existsSync(fp)) {
    return { active: false, tier: "free", statusMessage: "Free MIT tier active." };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(fp, "utf8")) as LicenseState;
    if (parsed.active && parsed.expiresAt && Date.parse(parsed.expiresAt) < Date.now()) {
      return { ...parsed, active: false, tier: "free", statusMessage: "License expired." };
    }
    return parsed;
  } catch {
    return { active: false, tier: "free", statusMessage: "Free MIT tier active." };
  }
}

export async function activatePolarLicense(
  licenseKey: string,
  options?: { label?: string; fetchImpl?: typeof fetch },
): Promise<LicenseState> {
  const key = licenseKey.trim();
  if (!key) throw new Error("License key cannot be empty.");
  const { apiBase, organizationId } = getPolarConfig();
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;

  const res = await fetchFn(`${apiBase}/v1/customer-portal/license-keys/activate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      key,
      organization_id: organizationId,
      label: options?.label || `${os.hostname()}-${os.platform()}`,
    }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`Polar activation failed (HTTP ${res.status}): ${errText || res.statusText}`);
  }

  const data = (await res.json()) as {
    id?: string;
    license_key?: { status?: string; expires_at?: string | null; customer?: { email?: string } };
  };
  const now = new Date().toISOString();
  const state: LicenseState = {
    active: true,
    tier: "pro",
    key,
    activationId: data.id,
    organizationId,
    customerEmail: data.license_key?.customer?.email,
    activatedAt: now,
    lastValidatedAt: now,
    expiresAt: data.license_key?.expires_at ?? null,
    statusMessage: "AuditDeck Pro/Agency license active.",
  };
  saveLicenseState(state);
  return state;
}

export async function validatePolarLicense(options?: {
  fetchImpl?: typeof fetch;
}): Promise<LicenseState> {
  const local = getLocalLicenseState();
  if (!local.key || !local.active) return local;
  const { apiBase, organizationId } = getPolarConfig();
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;

  try {
    const res = await fetchFn(`${apiBase}/v1/customer-portal/license-keys/validate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        key: local.key,
        organization_id: local.organizationId || organizationId,
        activation_id: local.activationId,
      }),
    });
    if (!res.ok) {
      const revoked: LicenseState = {
        ...local,
        active: false,
        tier: "free",
        statusMessage: `License invalid or revoked (HTTP ${res.status}).`,
      };
      saveLicenseState(revoked);
      return revoked;
    }
    const data = (await res.json()) as { status?: string; expires_at?: string | null };
    const valid = !data.status || data.status === "granted" || data.status === "active";
    const updated: LicenseState = {
      ...local,
      active: valid,
      tier: valid ? "pro" : "free",
      lastValidatedAt: new Date().toISOString(),
      expiresAt: data.expires_at ?? local.expiresAt ?? null,
      statusMessage: valid ? "License verified with Polar.sh." : `License status: ${data.status}`,
    };
    saveLicenseState(updated);
    return updated;
  } catch {
    const lastTs = local.lastValidatedAt ? Date.parse(local.lastValidatedAt) : 0;
    if (Date.now() - lastTs <= OFFLINE_GRACE_MS) {
      return { ...local, statusMessage: "Active (offline grace window)." };
    }
    return {
      ...local,
      active: false,
      tier: "free",
      statusMessage: "Offline grace expired; reconnect to validate license.",
    };
  }
}

export async function deactivatePolarLicense(options?: {
  fetchImpl?: typeof fetch;
}): Promise<{ deactivatedRemote: boolean; message: string }> {
  const local = getLocalLicenseState();
  const { apiBase, organizationId } = getPolarConfig();
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  let deactivatedRemote = false;

  if (local.key && local.activationId) {
    try {
      const res = await fetchFn(`${apiBase}/v1/customer-portal/license-keys/deactivate`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          key: local.key,
          organization_id: local.organizationId || organizationId,
          activation_id: local.activationId,
        }),
      });
      deactivatedRemote = res.ok;
    } catch {
      deactivatedRemote = false;
    }
  }
  const fp = getLicensePath();
  if (fs.existsSync(fp)) fs.unlinkSync(fp);
  return {
    deactivatedRemote,
    message: deactivatedRemote
      ? "Deactivated license remotely and cleared local state."
      : "Cleared local license state.",
  };
}
