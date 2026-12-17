import type { BetterAuthOptions } from "better-auth";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import type { SCIMGroupLockStrategy } from ".";
import { scim } from ".";

function createAuth(
	lockStrategy: SCIMGroupLockStrategy,
	database: BetterAuthOptions["database"] = memoryAdapter({}),
) {
	return betterAuth({
		baseURL: "http://localhost:3000",
		database,
		plugins: [
			scim({
				connections: [
					{
						id: "workforce",
						credentials: [
							{
								type: "bearer",
								id: "test-scim-token",
								token: "test-scim-token",
							},
						],
					},
				],
				groups: { lockStrategy },
			}),
		],
	});
}

describe("SCIM Group lock strategy", () => {
	it("refuses the row lock strategy on an adapter without row locks", async () => {
		await expect(createAuth("row").$context).rejects.toThrow(
			'groups.lockStrategy "row" needs a database with row locks',
		);
	});

	it("refuses an unknown lock strategy", () => {
		expect(() => createAuth("pessimistic" as SCIMGroupLockStrategy)).toThrow(
			'groups.lockStrategy must be "revision" or "row"',
		);
	});

	it("starts with the revision lock strategy on an adapter without row locks", async () => {
		await expect(createAuth("revision").$context).resolves.toBeDefined();
	});
});
