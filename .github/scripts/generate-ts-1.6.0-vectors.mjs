import { writeFileSync } from "node:fs";

const { deriveKeys } = await import("../../ts-reference/dist/core/keys/key-impls.js");
const { KeyId } = await import("../../ts-reference/dist/core/keys/key-id.js");

const vectorIds = [
  ["Ed448", KeyId.ED448],
  ["X448", KeyId.X448],
  ["EcdsaP256", KeyId.ECDSA_P256],
  ["EcdsaP384", KeyId.ECDSA_P384],
  ["EcdsaP521", KeyId.ECDSA_P521],
  ["EcdsaSecp256k1", KeyId.ECDSA_SECP256K1],
  ["EcdsaBrainpoolP256r1", KeyId.ECDSA_BRAINPOOL_P256R1],
  ["EcdsaBrainpoolP384r1", KeyId.ECDSA_BRAINPOOL_P384R1],
  ["EcdsaBrainpoolP512r1", KeyId.ECDSA_BRAINPOOL_P512R1],
  ["Rsa2048", KeyId.RSA_2048],
  ["Rsa3072", KeyId.RSA_3072],
  ["Rsa4096", KeyId.RSA_4096],
  ["CompositeMlDsa44Ed25519", KeyId.COMPOSITE_ML_DSA_44_ED25519],
  ["CompositeMlDsa65Ed25519", KeyId.COMPOSITE_ML_DSA_65_ED25519],
  ["CompositeMlDsa65EcdsaP256", KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256],
];

const seed = new Uint8Array(64).fill(0x5a);
const vectors = [];
for (const [rustId, tsId] of vectorIds) {
  const derived = deriveKeys(seed, [tsId]);
  const pair = derived.get(tsId);
  if (!pair) {
    throw new Error(`TypeScript did not derive ${tsId}`);
  }
  vectors.push({
    id: rustId,
    keyId: tsId,
    publicKey: Buffer.from(pair.publicKey).toString("base64"),
    secretKey: Buffer.from(pair.secretKey).toString("base64"),
  });
  pair.secretKey.fill(0);
}
seed.fill(0);

const output = {
  source: "Majikah/majik-key TypeScript 1.6.0 reference implementation",
  sourceCommit: "a3d04663525894e6a5195815e996ccaac206366f",
  seed: Buffer.from(new Uint8Array(64).fill(0x5a)).toString("base64"),
  vectors,
};
writeFileSync(
  "tests/fixtures/ts-v1.6.0-derived-keypairs.json",
  JSON.stringify(output, null, 2) + String.fromCharCode(10),
);
console.log(
  `Generated ${vectors.length} TypeScript 1.6.0 keypair vectors in tests/fixtures/ts-v1.6.0-derived-keypairs.json`,
);
