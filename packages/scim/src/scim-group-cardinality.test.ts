import type { User } from "better-auth";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { describe, expect, it } from "vitest";
import { scim } from ".";
import { SCIM_MAX_GROUP_MEMBERS } from "./group-schemas";

const USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

interface GroupRow {
	id: string;
	displayName: string;
	revision: number;
	updatedAt: Date;
}

interface GroupMemberRow {
	id: string;
	connectionId: string;
	groupId: string;
	scimUserId: string;
	membershipKey: string;
	createdAt: Date;
}

interface SCIMUserRow {
	id: string;
	connectionId?: string;
	displayName?: string;
}

function createFixture() {
	const data = {
		user: [] as User[],
		session: [] as { id: string }[],
		verification: [] as { id: string }[],
		account: [] as { id: string }[],
		scimConnectionBinding: [] as { id: string }[],
		scimIdentityTombstone: [] as { id: string }[],
		scimSubject: [] as { id: string; userId: string }[],
		scimUser: [] as SCIMUserRow[],
		scimGroup: [] as GroupRow[],
		scimGroupMember: [] as GroupMemberRow[],
		scimProjectionGrant: [] as { id: string }[],
	};
	const auth = betterAuth({
		baseURL: "http://localhost:3000",
		database: memoryAdapter(data),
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
			}),
		],
	});

	return {
		auth,
		data,
		headers: { authorization: "Bearer test-scim-token" },
	};
}

function createMemberReferences(count: number, prefix = "candidate") {
	return Array.from({ length: count }, (_, index) => ({
		value: `${prefix}-${index}`,
	}));
}

function expectCardinalityError(error: unknown, expectSCIMType = true) {
	expect(error).toMatchObject({
		statusCode: 400,
		body: expect.objectContaining({
			status: "400",
			...(expectSCIMType ? { scimType: "invalidValue" } : {}),
		}),
	});
}

describe("SCIM Group direct-member cardinality", () => {
	it("rejects an over-limit Group create without writing the Group", async () => {
		const { auth, data, headers } = createFixture();

		try {
			await auth.api.createSCIMGroup({
				body: {
					schemas: [GROUP_SCHEMA],
					displayName: "Engineering",
					members: createMemberReferences(SCIM_MAX_GROUP_MEMBERS + 1),
				},
				headers,
			});
			throw new Error("Expected Group creation to fail");
		} catch (error) {
			expectCardinalityError(error, false);
		}

		expect(data.scimGroup).toEqual([]);
		expect(data.scimGroupMember).toEqual([]);
	});

	it("rejects an over-limit Group replacement without partial writes", async () => {
		const { auth, data, headers } = createFixture();
		const user = await auth.api.createSCIMUser({
			body: { schemas: [USER_SCHEMA], userName: "ada@example.com" },
			headers,
		});
		const group = await auth.api.createSCIMGroup({
			body: {
				schemas: [GROUP_SCHEMA],
				displayName: "Engineering",
				members: [{ value: user.id }],
			},
			headers,
		});

		try {
			await auth.api.replaceSCIMGroup({
				params: { groupId: group.id },
				body: {
					schemas: [GROUP_SCHEMA],
					displayName: "Renamed Engineering",
					members: createMemberReferences(SCIM_MAX_GROUP_MEMBERS + 1),
				},
				headers,
			});
			throw new Error("Expected Group replacement to fail");
		} catch (error) {
			expectCardinalityError(error, false);
		}

		expect(data.scimGroup.find((row) => row.id === group.id)).toMatchObject({
			displayName: "Engineering",
		});
		expect(data.scimGroupMember).toEqual([
			expect.objectContaining({ groupId: group.id, scimUserId: user.id }),
		]);
	});

	it("rejects an over-limit membership add without partial writes", async () => {
		const { auth, data, headers } = createFixture();
		const user = await auth.api.createSCIMUser({
			body: { schemas: [USER_SCHEMA], userName: "ada@example.com" },
			headers,
		});
		const group = await auth.api.createSCIMGroup({
			body: {
				schemas: [GROUP_SCHEMA],
				displayName: "Engineering",
			},
			headers,
		});
		const createdAt = new Date();
		data.scimGroupMember.push(
			...createMemberReferences(SCIM_MAX_GROUP_MEMBERS, "existing").map(
				(member, index) => ({
					id: `membership-${index}`,
					connectionId: "workforce",
					groupId: group.id,
					scimUserId: member.value,
					membershipKey: `membership-key-${index}`,
					createdAt,
				}),
			),
		);
		const groupUpdatedAt = data.scimGroup.find(
			(row) => row.id === group.id,
		)?.updatedAt;

		try {
			await auth.api.patchSCIMGroup({
				params: { groupId: group.id },
				body: {
					schemas: [PATCH_SCHEMA],
					Operations: [
						{ op: "add", path: "members", value: [{ value: user.id }] },
					],
				},
				headers,
			});
			throw new Error("Expected Group membership addition to fail");
		} catch (error) {
			expectCardinalityError(error);
		}

		expect(data.scimGroupMember).toHaveLength(SCIM_MAX_GROUP_MEMBERS);
		expect(data.scimGroupMember).not.toContainEqual(
			expect.objectContaining({ scimUserId: user.id }),
		);
		expect(
			data.scimGroup.find((row) => row.id === group.id)?.updatedAt,
		).toEqual(groupUpdatedAt);
	});

	it("bounds a Group response when persisted state violates the invariant", async () => {
		const { auth, data, headers } = createFixture();
		const group = await auth.api.createSCIMGroup({
			body: {
				schemas: [GROUP_SCHEMA],
				displayName: "Engineering",
			},
			headers,
		});
		const createdAt = new Date();
		const persistedMembers = createMemberReferences(
			SCIM_MAX_GROUP_MEMBERS + 1,
			"persisted",
		);
		data.scimUser.push(
			...persistedMembers.map((member) => ({
				id: member.value,
				connectionId: "workforce",
				displayName: member.value,
			})),
		);
		data.scimGroupMember.push(
			...persistedMembers.map((member, index) => ({
				id: `persisted-membership-${index}`,
				connectionId: "workforce",
				groupId: group.id,
				scimUserId: member.value,
				membershipKey: `persisted-membership-key-${index}`,
				createdAt,
			})),
		);

		await expect(
			auth.api.getSCIMGroup({
				params: { groupId: group.id },
				headers,
			}),
		).rejects.toMatchObject({
			statusCode: 500,
			body: expect.objectContaining({ status: "500" }),
		});
	});
});
