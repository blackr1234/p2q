"use strict";

const PAD_LENGTH = 50;
const ENCRYPTED_LENGTH = 127;
const FRAGMENT_PREFIX = "#d=";

function base64urlEncode(bytes) {
	let binary = "";
	bytes.forEach((b) => {
		binary += String.fromCharCode(b);
	});
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlDecode(text) {
	if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("Invalid Base64URL string.");
	const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
	return Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0));
}

// Output validation: exactly 127 printable ASCII characters, no spaces.
function isValidEncryptedString(text) {
	return typeof text === "string" && new RegExp(`^[\\x21-\\x7E]{${ENCRYPTED_LENGTH}}$`).test(text);
}

// AAD: version, service name length, service name, user ID length, user ID.
function buildAad(version, serviceName, userId) {
	const encoder = new TextEncoder();
	const sn = encoder.encode(serviceName);
	const uid = encoder.encode(userId);
	return Uint8Array.from([version, sn.length, ...sn, uid.length, ...uid]);
}

function buildJson(sn, uid, v) {
	return JSON.stringify({ sn, uid, v });
}

function parseJson(text) {
	let data;
	try {
		data = JSON.parse(text);
	} catch {
		throw new Error("The JSON value is not valid JSON.");
	}
	if (!data || ["sn", "uid", "v"].some((key) => typeof data[key] !== "string")) {
		throw new Error('The JSON value must contain the text fields "sn", "uid" and "v".');
	}
	return data;
}

function buildUrl(baseUrl, json) {
	return `${baseUrl}${FRAGMENT_PREFIX}${encodeURIComponent(btoa(json))}`;
}

function parseFragment(hash) {
	return atob(decodeURIComponent(hash.slice(FRAGMENT_PREFIX.length)));
}

function isProduction(hostname) {
	return hostname.endsWith(".github.io");
}

// Production uses the GitHub Pages URL; localhost and file:// use the current URL.
function getBaseUrl(loc, productionUrl) {
	return isProduction(loc.hostname) ? productionUrl : loc.href.split(/[?#]/)[0];
}

function sanitizeFilename(name) {
	return name.replace(/[\\/:*?"<>|\x00-\x1F]/g, "_");
}
