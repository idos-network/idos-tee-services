//
// This script is used to repopulate the 3d-db with users from our own DB
// It needs FLE_MASTER_KEY, the base64 content of /run/secrets/fle_master_key in the enclave
//

import { GROUP_NAME } from "../env.ts";
import { enrollUser } from "../providers/api.ts";
import { getMembers } from "../providers/db.ts";

async function repopulate3dDb() {
  const members = await getMembers(GROUP_NAME);
  console.log(`Repopulating 3d-db with ${members.length} users...`);

  for (const member of members) {
    try {
      await enrollUser({ userId: member, groupName: GROUP_NAME });
      console.log(`Enrolled user ${member} into 3d-db`);
    } catch (err) {
      console.error(`Failed to enroll user ${member}:`, err);
    }
  }

  console.log("Repopulation complete.");
}

repopulate3dDb();
