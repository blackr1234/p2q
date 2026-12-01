"use strict";

// TODO: replace with the real GitHub Pages URL of this site (keep the trailing slash).
const PRODUCTION_URL = "https://blackr1234.github.io/p2q/";

const NO_SPACE = /^[\x21-\x7E]+$/;
const WITH_SPACE = /^[\x20-\x7E]+$/;
const RULES = {
	master: { name: "Master password", min: 10, max: 50, re: NO_SPACE },
	password: { name: "Service password", min: 10, max: 50, re: NO_SPACE },
	service: { name: "Service / domain name", min: 2, max: 20, re: WITH_SPACE },
	userId: { name: "User ID", min: 5, max: 40, re: NO_SPACE },
};

const $ = (id) => document.getElementById(id);
let current = null; // { sn, uid, v, url } of the latest encryption

// ---------- Validation ----------
function validateField(value, rule) {
	if (value.length < rule.min || value.length > rule.max) {
		return `${rule.name} must be ${rule.min} to ${rule.max} characters.`;
	}
	if (!rule.re.test(value)) {
		const spaces = rule.re === WITH_SPACE ? " and spaces" : " (no spaces)";
		return `${rule.name} may only contain ASCII letters, digits and symbols${spaces}.`;
	}
	return "";
}

// ---------- UI helpers ----------
function read(id) {
	const el = $(id);
	el.value = el.value.trim();
	return el.value;
}

function showMsg(id, text, kind = "error") {
	const el = $(id);
	el.textContent = text;
	el.className = `banner ${kind}`;
	el.hidden = !text;
}

function mask(input) {
	input.type = "password";
	input.nextElementSibling.textContent = "Show";
}

function switchTab(name) {
	document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
	document.querySelectorAll(".panel").forEach((p) => {
		p.hidden = p.id !== `panel-${name}`;
	});
}

async function withBusy(button, task) {
	const label = button.textContent;
	button.disabled = true;
	button.textContent = "Working...";
	try {
		await task();
	} finally {
		button.disabled = false;
		button.textContent = label;
	}
}

// ---------- Canvas ----------
function drawImage(canvas, matrix, sn, uid, date, testing) {
	const scale = 6,
		quiet = 4,
		head = 100,
		foot = 44;
	const side = (matrix.length + quiet * 2) * scale;
	canvas.width = side;
	canvas.height = head + side + foot;
	const g = canvas.getContext("2d");
	g.fillStyle = "#fff";
	g.fillRect(0, 0, canvas.width, canvas.height);
	g.fillStyle = "#000";
	g.textAlign = "center";
	g.font = "bold 32px sans-serif";
	g.fillText(sn, side / 2, 44, side - 40);
	g.font = "26px sans-serif";
	g.fillText(uid, side / 2, 84, side - 40);
	matrix.forEach((row, y) =>
		row.forEach((dark, x) => {
			if (dark) g.fillRect((x + quiet) * scale, head + (y + quiet) * scale, scale, scale);
		}),
	);
	// g.fillStyle = "#c62828";
	g.font = "16px sans-serif";
	g.fillText(`${date}${testing ? "     For testing only" : ""}`, side / 2, head + side + 30);
}

// ---------- Actions ----------
async function decryptRecord(master, { sn, uid, v }) {
	const payload = base64urlDecode(v);
	return decrypt(master, payload, buildAad(payload[0], sn, uid));
}

async function onEncrypt() {
	["encryptMsg", "resultMsg", "verifyMsg"].forEach((id) => showMsg(id, ""));
	$("result").hidden = true;
	const master = read("master"),
		sn = read("service"),
		uid = read("userId"),
		pw = read("password");
	const errors = [
		validateField(master, RULES.master),
		validateField(sn, RULES.service),
		validateField(uid, RULES.userId),
		validateField(pw, RULES.password),
		master === pw ? "Master password and service password must be different." : "",
	].filter(Boolean);
	if (errors.length) return showMsg("encryptMsg", errors.join("\n"));
	try {
		const payload = await encrypt(master, pw, buildAad(CURRENT_VERSION, sn, uid), PAD_LENGTH);
		const v = base64urlEncode(payload);
		if (!isValidEncryptedString(v)) throw new Error("The encrypted string failed output validation.");
		const json = buildJson(sn, uid, v);
		const url = buildUrl(getBaseUrl(location, PRODUCTION_URL), json);

		const now = new Date();
		const dateYYMMDD = new Date(now - now.getTimezoneOffset() * 60000)
			.toISOString()
			.slice(2, 10)
			.replaceAll("-", "");

		drawImage($("qr-canvas"), qrEncode(url), sn, uid, dateYYMMDD, !isProduction(location.hostname));
		$("qr-url").href = url;
		current = { sn, uid, v, url, json };
		$("verifyMaster").value = "";
		mask($("verifyMaster"));
		$("result").hidden = false;
	} catch (e) {
		showMsg("encryptMsg", e.message);
	}
}

async function onVerify() {
	const master = read("verifyMaster");
	const error = validateField(master, RULES.master);
	if (error) return showMsg("verifyMsg", error);
	try {
		await decryptRecord(master, current);
		showMsg("verifyMsg", "Verified: this master password decrypts the result.", "success");
	} catch {
		showMsg("verifyMsg", "Verification failed: this master password does not decrypt the result.");
	}
}

async function onDecrypt() {
	showMsg("decryptMsg", "");
	const output = $("output");
	output.value = "";
	mask(output);
	const master = read("master");
	const text = read("json");
	const masterError = validateField(master, RULES.master);
	if (masterError) return showMsg("decryptMsg", masterError);
	try {
		if (!text) throw new Error("JSON value is required.");
		const record = parseJson(text);
		const errors = [
			validateField(record.sn, RULES.service),
			validateField(record.uid, RULES.userId),
			isValidEncryptedString(record.v)
				? ""
				: `Encrypted value (v) must be ${ENCRYPTED_LENGTH} printable characters without spaces.`,
		].filter(Boolean);
		if (errors.length) throw new Error(errors.join("\n"));
		output.value = await decryptRecord(master, record);
	} catch (e) {
		showMsg("decryptMsg", e.message);
	}
}

function onSave() {
	$("qr-canvas").toBlob((blob) => {
		const link = document.createElement("a");
		link.href = URL.createObjectURL(blob);
		const now = new Date();
		const dateYYMMDD = new Date(now - now.getTimezoneOffset() * 60000)
			.toISOString()
			.slice(2, 10)
			.replaceAll("-", "");
		link.download = sanitizeFilename(`${current.sn}-${current.uid}-${dateYYMMDD}.png`);
		link.click();
		setTimeout(() => URL.revokeObjectURL(link.href), 1000);
	});
}

function onCopyUrl() {
	const area = document.createElement("textarea");
	area.value = current.url;
	document.body.appendChild(area);
	area.select();
	const ok = document.execCommand("copy");
	area.remove();
	showMsg(
		"resultMsg",
		ok ? "URL copied to clipboard." : "Copy URL failed. Copy the URL manually.",
		ok ? "success" : "error",
	);
}

function onCopyJson() {
	const area = document.createElement("textarea");
	area.value = current.json;
	document.body.appendChild(area);
	area.select();
	const ok = document.execCommand("copy");
	area.remove();
	showMsg("resultMsg", ok ? "JSON copied to clipboard." : "Copy JSON failed.", ok ? "success" : "error");
}

// ---------- Startup ----------
function loadFragment() {
	if (!location.hash.startsWith(FRAGMENT_PREFIX)) return;
	switchTab("decrypt-json");
	try {
		$("json").value = parseFragment(location.hash);
	} catch {
		showMsg("decryptMsg", "The URL fragment could not be decoded.");
	}
	history.replaceState(null, "", location.href.split("#")[0]);
}

document.querySelectorAll("small[data-rule]").forEach((el) => {
	const rule = RULES[el.dataset.rule];
	el.textContent = `(${rule.min} to ${rule.max} characters)`;
});
document.querySelectorAll("input[data-rule]").forEach((el) => {
	el.maxLength = RULES[el.dataset.rule].max;
});

document.addEventListener("click", (e) => {
	const toggle = e.target.closest(".toggle");
	if (toggle) {
		const input = toggle.previousElementSibling;
		const reveal = input.type === "password";
		input.type = reveal ? "text" : "password";
		toggle.textContent = reveal ? "Hide" : "Show";
	}
	const tab = e.target.closest("[data-tab]");
	if (tab) switchTab(tab.dataset.tab);
});
$("encryptBtn").onclick = () => withBusy($("encryptBtn"), onEncrypt);
$("verifyBtn").onclick = () => withBusy($("verifyBtn"), onVerify);
$("decryptBtn").onclick = () => withBusy($("decryptBtn"), onDecrypt);
$("downloadQrButton").onclick = onSave;
$("copyUrlBtn").onclick = onCopyUrl;
$("copyJsonBtn").onclick = onCopyJson;
$("qr-canvas").onclick = () => window.open(current.url, "_blank", "noopener");
loadFragment();

// ========== Decrypt from image - QR reader ==========

(() => {
	const $ = (id) => document.getElementById(id);
	const drop = $("drop");
	const file = $("file");
	const out = $("qr-output");
	const status = $("status");
	const preview = $("preview");
	const buttonGroup = $("decrypt-qr-button-group");
	let last = null;

	const render = () => {
		if (!last) return;
		out.value = last.text;
		status.hidden = false;
		out.hidden = false;
		buttonGroup.hidden = false;
	};
	const setStatus = (msg, cls) => {
		status.textContent = msg;
		status.className = cls || "";
	};

	async function handle(f) {
		status.hidden = true;
		out.hidden = true;
		buttonGroup.hidden = true;

		if (!f || !f.type.startsWith("image/")) {
			setStatus("That is not an image file.", "err");
			return;
		}
		preview.src = URL.createObjectURL(f);
		preview.style.display = "block";
		setStatus("Reading…");
		out.value = "";
		last = null;
		await new Promise((r) => setTimeout(r, 30)); // let the UI paint before the heavy work
		try {
			last = await QRReader.decodeFile(f);
			setStatus(
				`Decoded: version ${last.version}, error correction ${last.ecLevel}, mask ${last.mask}, ` +
					`${last.errorsCorrected} byte(s) corrected.`,
				"ok",
			);
			render();
		} catch (e) {
			setStatus("Could not read version 15 QR code: " + e.message, "err");
			status.hidden = false;
		}
	}

	drop.addEventListener("click", () => file.click());
	drop.addEventListener("keydown", (e) => {
		if (e.key === "Enter" || e.key === " ") {
			e.preventDefault();
			file.click();
		}
	});
	file.addEventListener("change", () => handle(file.files[0]));
	["dragenter", "dragover"].forEach((t) =>
		drop.addEventListener(t, (e) => {
			e.preventDefault();
			drop.classList.add("over");
		}),
	);
	["dragleave", "drop"].forEach((t) =>
		drop.addEventListener(t, (e) => {
			e.preventDefault();
			drop.classList.remove("over");
		}),
	);
	drop.addEventListener("drop", (e) => {
		handle(e.dataTransfer.files[0]);
	});
	// stop the browser from navigating to a file dropped outside the zone
	["dragover", "drop"].forEach((t) => window.addEventListener(t, (e) => e.preventDefault()));
	window.addEventListener("paste", (e) => {
		const item = [...(e.clipboardData?.items || [])].find((i) => i.type.startsWith("image/"));
		if (item) handle(item.getAsFile());
	});
	$("copy").addEventListener("click", () => {
		out.select();
		navigator.clipboard?.writeText(out.value).catch(() => document.execCommand("copy"));
	});
	$("go-to-decrypt").addEventListener("click", () => {
		out.select();
		switchTab("decrypt-json");

		try {
			const { hash } = new URL(out.value);
			$("json").value = parseFragment(hash);
		} catch (e) {
			setStatus("URL is not correct: " + e.message, "err");
		}
	});
})();

(() => {
	const $ = (id) => document.getElementById(id);
	const lengthEl = $("length");
	const lenValue = $("lenValue");
	const symbolsEl = $("symbols");
	const symText = $("symText");
	const output = $("generated-password");

	lengthEl.addEventListener("input", () => {
		lenValue.textContent = lengthEl.value;
	});
	symbolsEl.addEventListener("change", () => {
		symText.textContent = symbolsEl.checked ? "Yes" : "No";
	});
	$("generatePassword").addEventListener("click", () => {
		output.value = generateRandomPassword(Number(lengthEl.value), symbolsEl.checked);
	});
})();
