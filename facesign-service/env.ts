export const GROUP_NAME = "facesign-users"; // Default group for idOS-app
export const FACE_SIGN_GROUP_NAME = "pinocchio-users"; // This is FaceSign Users group name (old one to not confuse)
export const FACETEC_SERVER = process.env.FACETEC_SERVER ?? "http://127.0.0.1:5000/";
export const MONGO_URI = "INSERT YOUR MONGO URL HERE";
export const DB_COLLECTION_NAME = "faceSignGroupMembers";
export const DB_NAME = "face-sign-data";
export const FACETEC_DB_NAME = "facetec-sdk-data";
export const FACETEC_SESSION_COLLECTION = "Session";
// base64, 96 bytes: master key of the image encryption, see scripts/run.ash
// biome-ignore lint/style/noNonNullAssertion: providers/db.ts fails at import without it
export const FLE_MASTER_KEY = process.env.FLE_MASTER_KEY!;
export const FLE_KEY_ALIAS = "facetec-server-encryption";
export const KEY_1_MULTIBASE_PUBLIC_PATH = "./multibase_key_1_public.txt";
export const HOST = "INSERT YOUR HOST HERE";
export const JWT_PRIVATE_KEY = "./jwt_token_private.pem";
export const RELAY_JWT_PUBLIC_KEY_BASE_64 = "INSERT YOUR RELAY JWT PUBLIC KEY HERE";
