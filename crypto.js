"use strict";

// Supported payload versions, and the version used for new encryptions.
const SUPPORTED_VERSIONS = [1];
const CURRENT_VERSION = 1;

const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const TAG_BITS = 128;
const PBKDF2_ITERATIONS = 600000;
const HEADER_LENGTH = 1 + SALT_LENGTH + IV_LENGTH;

async function deriveKey(masterPassword, salt) {
	const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(masterPassword), "PBKDF2", false, [
		"deriveKey",
	]);
	return crypto.subtle.deriveKey(
		{ name: "PBKDF2", hash: "SHA-512", salt, iterations: PBKDF2_ITERATIONS },
		material,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

// Returns version(1) + salt(16) + iv(12) + ciphertext(padLength) + tag(16) as a Uint8Array.
async function encrypt(masterPassword, plaintext, aad, padLength) {
	const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
	const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
	const padded = new Uint8Array(padLength); // zero-filled = 0x00 padding
	padded.set(new TextEncoder().encode(plaintext));
	const key = await deriveKey(masterPassword, salt);
	const sealed = await crypto.subtle.encrypt(
		{ name: "AES-GCM", iv, additionalData: aad, tagLength: TAG_BITS },
		key,
		padded,
	);
	return Uint8Array.from([CURRENT_VERSION, ...salt, ...iv, ...new Uint8Array(sealed)]);
}

async function decrypt(masterPassword, payload, aad) {
	if (!SUPPORTED_VERSIONS.includes(payload[0])) {
		throw new Error(`Unsupported version: ${payload[0]}`);
	}
	const salt = payload.slice(1, 1 + SALT_LENGTH);
	const iv = payload.slice(1 + SALT_LENGTH, HEADER_LENGTH);
	try {
		const key = await deriveKey(masterPassword, salt);
		const padded = new Uint8Array(
			await crypto.subtle.decrypt(
				{ name: "AES-GCM", iv, additionalData: aad, tagLength: TAG_BITS },
				key,
				payload.slice(HEADER_LENGTH),
			),
		);
		let end = padded.length;
		while (end > 0 && padded[end - 1] === 0) end--;
		return new TextDecoder().decode(padded.subarray(0, end));
	} catch {
		throw new Error("Decryption failed: wrong master password or the data has been altered.");
	}
}
