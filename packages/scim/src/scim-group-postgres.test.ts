import { randomUUID } from "node:crypto";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { PostgresDialect } from "kysely";
import { Pool } from "pg";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { SCIMGroupLockStrategy } from ".";
import { scim } from ".";
import { SCIM_MAX_GROUP_MEMBERS } from "./group-schemas";

const CONNECTION_STRING =
	process.env.SCIM_POSTGRES_URL ??
	"postgres://user:password@localhost:5433/better_auth";
const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const headers = { authorization: "Bearer postgres-scim-token" };

async function createPostgresAuth(
	schema: string,
	lockStrategy?: SCIMGroupLockStrategy,
) {
	const admin = new Pool({ connectionString: CONNECTION_STRING });
	await admin.query(`CREATE SCHEMA "${schema}"`);
	await admin.end();
	// More connections than parallel requests, so the requests wait on the Group row, not on the pool.
	const pool = new Pool({
		connectionString: CONNECTION_STRING,
		options: `-c search_path="${schema}"`,
		max: 40,
	});
	const auth = betterAuth({
		baseURL: "http://localhost:3000",
		database: {
			dialect: new PostgresDialect({ pool }),
			type: "postgres",
			transaction: true,
		},
		plugins: [
			scim({
				connections: [
					{
						id: "workforce",
						credentials: [
							{
								type: "bearer",
								id: "postgres-scim-token",
								token: "postgres-scim-token",
							},
						],
					},
				],
				...(lockStrategy ? { groups: { lockStrategy } } : {}),
			}),
		],
	});
	await (await getMigrations(auth.options)).runMigrations();
	return { auth, pool };
}

async function dropSchema(schema: string) {
	const admin = new Pool({ connectionString: CONNECTION_STRING });
	await admin.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`);
	await admin.end();
}

type PostgresAuth = Awaited<ReturnType<typeof createPostgresAuth>>["auth"];

async function createUsers(auth: PostgresAuth, count: number, prefix: string) {
	const ids: string[] = [];
	for (let offset = 0; offset < count; offset += 25) {
		const batch = await Promise.all(
			Array.from({ length: Math.min(25, count - offset) }, (_, index) =>
				auth.api.createSCIMUser({
					body: {
						schemas: [USER_SCHEMA],
						userName: `${prefix}-${offset + index}@example.com`,
					},
					headers,
				}),
			),
		);
		ids.push(...batch.map((user) => user.id));
	}
	return ids;
}

function addMember(auth: PostgresAuth, groupId: string, scimUserId: string) {
	return auth.api.patchSCIMGroup({
		params: { groupId },
		body: {
			schemas: [PATCH_SCHEMA],
			Operations: [
				{ op: "add", path: "members", value: [{ value: scimUserId }] },
			],
		},
		headers,
	});
}

async function countMembers(pool: Pool, groupId: string) {
	const result = await pool.query<{ members: number }>(
		`SELECT count(*)::int AS members FROM "scimGroupMember" WHERE "groupId" = $1`,
		[groupId],
	);
	return result.rows[0]?.members;
}

describe("SCIM Group writes on PostgreSQL", () => {
	let postgresAvailable = false;
	let schema: string | undefined;
	let pool: Pool | undefined;

	beforeAll(async () => {
		const probe = new Pool({
			connectionString: CONNECTION_STRING,
			connectionTimeoutMillis: 2000,
		});
		try {
			await probe.query("SELECT 1");
			postgresAvailable = true;
		} catch {
			// Integration tests require the local PostgreSQL test database.
		} finally {
			await probe.end();
		}
	});

	beforeEach(({ skip }) => {
		if (!postgresAvailable)
			skip("Local PostgreSQL test database is unavailable");
		schema = `scim_group_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
	});

	afterEach(async () => {
		await pool?.end();
		pool = undefined;
		if (schema && postgresAvailable) await dropSchema(schema);
		schema = undefined;
	});

	// Microsoft Entra ID's initial provisioning sends one member per PATCH, several at once.
	it("stores every member when parallel PATCHes each add one member to the same Group", async () => {
		const instance = await createPostgresAuth(schema!, "row");
		pool = instance.pool;
		const userIds = await createUsers(instance.auth, 24, "parallel");
		const group = await instance.auth.api.createSCIMGroup({
			body: { schemas: [GROUP_SCHEMA], displayName: "parallel" },
			headers,
		});

		const outcomes = await Promise.allSettled(
			userIds.map((userId) => addMember(instance.auth, group.id, userId)),
		);

		expect(outcomes.filter((outcome) => outcome.status === "rejected")).toEqual(
			[],
		);
		expect(await countMembers(instance.pool, group.id)).toBe(userIds.length);
	}, 60_000);

	it("answers 409 to some parallel PATCHes with the default revision lock strategy", async () => {
		const instance = await createPostgresAuth(schema!);
		pool = instance.pool;
		const userIds = await createUsers(instance.auth, 24, "revision");
		const group = await instance.auth.api.createSCIMGroup({
			body: { schemas: [GROUP_SCHEMA], displayName: "revision" },
			headers,
		});

		const outcomes = await Promise.allSettled(
			userIds.map((userId) => addMember(instance.auth, group.id, userId)),
		);

		const conflicts = outcomes.filter(
			(outcome) =>
				outcome.status === "rejected" &&
				(outcome.reason as { statusCode?: number }).statusCode === 409,
		);
		expect(conflicts.length).toBeGreaterThan(0);
		expect(await countMembers(instance.pool, group.id)).toBe(
			userIds.length - conflicts.length,
		);
	}, 60_000);

	it("keeps the member limit when two additions race for the last place", async () => {
		const instance = await createPostgresAuth(schema!, "row");
		pool = instance.pool;
		const existing = await createUsers(
			instance.auth,
			SCIM_MAX_GROUP_MEMBERS - 1,
			"existing",
		);
		const candidates = await createUsers(instance.auth, 2, "candidate");
		const group = await instance.auth.api.createSCIMGroup({
			body: { schemas: [GROUP_SCHEMA], displayName: "almost-full" },
			headers,
		});
		// Batches of 100: this branch still validates member references with one unbounded
		// findMany, which stops at defaultFindManyLimit (100).
		for (let offset = 0; offset < existing.length; offset += 100) {
			await instance.auth.api.patchSCIMGroup({
				params: { groupId: group.id },
				body: {
					schemas: [PATCH_SCHEMA],
					Operations: [
						{
							op: "add",
							path: "members",
							value: existing
								.slice(offset, offset + 100)
								.map((value) => ({ value })),
						},
					],
				},
				headers,
			});
		}

		const outcomes = await Promise.allSettled(
			candidates.map((userId) => addMember(instance.auth, group.id, userId)),
		);

		expect(
			outcomes.filter((outcome) => outcome.status === "fulfilled"),
		).toHaveLength(1);
		expect(
			outcomes.find((outcome) => outcome.status === "rejected"),
		).toMatchObject({
			reason: {
				statusCode: 400,
				body: expect.objectContaining({ scimType: "invalidValue" }),
			},
		});
		expect(await countMembers(instance.pool, group.id)).toBe(
			SCIM_MAX_GROUP_MEMBERS,
		);
	}, 120_000);
});
