import type { DBAdapter } from "better-auth";
import { BetterAuthError } from "better-auth";
import type { SCIMGroupLockStrategy } from "./configuration";

/** Rejects adapters whose transaction method is only the sequential fallback. */
export function assertNativeSCIMTransactions(
	adapter: Pick<DBAdapter, "options">,
): void {
	if (typeof adapter.options?.adapterConfig.transaction === "function") return;
	throw new BetterAuthError(
		"The scim plugin requires a database adapter with native transaction support.",
	);
}

/** Resolves `groups.lockStrategy`, defaulting to the revision check. */
export function resolveSCIMGroupLockStrategy(
	lockStrategy: unknown,
): SCIMGroupLockStrategy {
	if (lockStrategy === undefined) return "revision";
	if (lockStrategy === "revision" || lockStrategy === "row")
		return lockStrategy;
	throw new BetterAuthError(
		'The scim plugin option groups.lockStrategy must be "revision" or "row".',
	);
}

// Adapters whose writes never wait for another transaction's lock on the same row.
const ADAPTERS_WITHOUT_ROW_LOCKS = new Set(["memory", "mongodb-adapter"]);

/** Rejects the "row" lock strategy on adapters that cannot provide it. */
export function assertSCIMGroupLockStrategySupported(
	adapter: Pick<DBAdapter, "options">,
	lockStrategy: SCIMGroupLockStrategy,
): void {
	if (lockStrategy !== "row") return;
	const adapterId = adapter.options?.adapterConfig.adapterId;
	if (adapterId === undefined || !ADAPTERS_WITHOUT_ROW_LOCKS.has(adapterId)) {
		return;
	}
	throw new BetterAuthError(
		`The scim plugin option groups.lockStrategy "row" needs a database with row locks; the ${adapterId} adapter has none.`,
	);
}
