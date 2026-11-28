// Run in the browser console after crypto.js and utils.js.
(async () => {
	let passed = 0,
		failed = 0;
	const check = (name, ok) => {
		if (ok) passed++;
		else {
			failed++;
			console.error(`FAIL: ${name}`);
		}
	};
	const fails = async (name, fn, pattern) => {
		try {
			await fn();
			check(name, false);
		} catch (e) {
			check(name, !pattern || pattern.test(e.message));
		}
	};
	const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
	const flip = (bytes, i) => {
		const c = bytes.slice();
		c[i] ^= 1;
		return c;
	};
	const enc = (m, pw, sn, uid) => encrypt(m, pw, buildAad(CURRENT_VERSION, sn, uid), PAD_LENGTH);
	const dec = (m, p, sn, uid, version = p[0]) => decrypt(m, p, buildAad(version, sn, uid));

	console.log("Running crypto tests (PBKDF2 is slow by design, please wait)...");

	// ---- Round trips across varied inputs ----
	const cases = [
		{ m: "abcdefghij", pw: "0123456789", sn: "ab", uid: "abcde" },
		{
			m: "Aa1!".repeat(12) + "Zz",
			pw: "p@ss".repeat(12) + "W0",
			sn: "My Bank Service Name",
			uid: "user." + "x".repeat(35),
		},
		{ m: "!@#$%^&*()", pw: "~`-_=+[]{}|;:,.<>/?", sn: "a b", uid: "user@example.com" },
		{ m: "Passw0rd!!", pw: "\"quoted\\back\\slash'", sn: "Gmail", uid: "john.doe@gmail.com" },
		{ m: "0000000000", pw: "9999999999", sn: "X1", uid: "id_12345" },
		{ m: "The-Quick-Brown-Fox-1-Lazy-Dog!", pw: "Zq9#Zq9#Zq9#", sn: "github.com", uid: "octocat-2024" },
	];
	for (let i = 0; i < 10; i++) {
		cases.push({
			m: `Master#${i}Pass!`,
			pw: `Pw${i}` + "x".repeat(i * 4 + 7),
			sn: `Svc ${i}`,
			uid: `user${i}@test.io`,
		});
	}
	for (const [i, c] of cases.entries()) {
		const payload = await enc(c.m, c.pw, c.sn, c.uid);
		const v = base64urlEncode(payload);
		check(`case ${i}: round trip via Base64URL`, (await dec(c.m, base64urlDecode(v), c.sn, c.uid)) === c.pw);
		check(`case ${i}: payload is 95 bytes`, payload.length === 95);
		check(`case ${i}: version byte`, payload[0] === CURRENT_VERSION);
		check(`case ${i}: output is 127 printable characters`, isValidEncryptedString(v));
	}

	// ---- Tampering and wrong inputs ----
	const B = cases[3];
	const P = await enc(B.m, B.pw, B.sn, B.uid);
	check("baseline decrypts", (await dec(B.m, P, B.sn, B.uid)) === B.pw);

	for (const [i, m] of ["passw0rd!!", "Passw0rd!!!", "Passw0rd!", "Completely-Different-1"].entries()) {
		await fails(`wrong master password #${i}`, () => dec(m, P, B.sn, B.uid), /decryption failed/i);
	}
	const labels = [
		["service name case", "gmail", B.uid],
		["service name suffix", "Gmail2", B.uid],
		["user ID truncated", B.sn, "john.doe@gmail.co"],
		["user ID case", B.sn, "John.doe@gmail.com"],
		["labels swapped", B.uid, B.sn],
		["labels empty", "", ""],
	];
	for (const [name, sn, uid] of labels) {
		await fails(`AAD mismatch: ${name}`, () => dec(B.m, P, sn, uid), /decryption failed/i);
	}
	await fails("AAD mismatch: version", () => dec(B.m, P, B.sn, B.uid, 2), /decryption failed/i);
	await fails("AAD mismatch: empty AAD", () => decrypt(B.m, P, new Uint8Array(0)), /decryption failed/i);

	for (const i of [1, 16, 17, 28, 29, 53, 78, 79, 94]) {
		await fails(`flipped payload byte ${i}`, () => dec(B.m, flip(P, i), B.sn, B.uid), /decryption failed/i);
	}
	for (const version of [0, 2, 3, 255]) {
		const q = P.slice();
		q[0] = version;
		await fails(`unsupported version ${version}`, () => dec(B.m, q, B.sn, B.uid, version), /unsupported version/i);
	}
	await fails("empty payload", () => dec(B.m, new Uint8Array(0), B.sn, B.uid), /unsupported version/i);
	for (const len of [94, 60, 1]) {
		await fails(`payload truncated to ${len}`, () => dec(B.m, P.slice(0, len), B.sn, B.uid), /decryption failed/i);
	}
	await fails(
		"payload with extra byte",
		() => dec(B.m, Uint8Array.from([...P, 0]), B.sn, B.uid),
		/decryption failed/i,
	);

	// ---- Randomness ----
	const P2 = await enc(B.m, B.pw, B.sn, B.uid);
	check("same input gives different payload", !same(P, P2));
	check("salt differs", !same(P.slice(1, 17), P2.slice(1, 17)));
	check("IV differs", !same(P.slice(17, 29), P2.slice(17, 29)));
	check("ciphertext differs", !same(P.slice(29, 79), P2.slice(29, 79)));
	check("second payload decrypts", (await dec(B.m, P2, B.sn, B.uid)) === B.pw);
	const P3 = await enc("Another#Master1", B.pw, B.sn, B.uid);
	check("different master gives different payload", !same(P.slice(29, 79), P3.slice(29, 79)));
	check("third payload decrypts with its own master", (await dec("Another#Master1", P3, B.sn, B.uid)) === B.pw);
	await fails("third payload rejects first master", () => dec(B.m, P3, B.sn, B.uid), /decryption failed/i);

	// ---- Generic pad length ----
	for (const len of [16, 32, 50, 64, 100]) {
		const p = await encrypt(B.m, "secret-value", buildAad(1, "sn", "uid"), len);
		check(`padLength ${len}: payload is ${45 + len} bytes`, p.length === 45 + len);
		check(`padLength ${len}: round trip`, (await decrypt(B.m, p, buildAad(1, "sn", "uid"))) === "secret-value");
	}

	// ---- Length boundaries ----
	const text = (len) => "Ab1!".repeat(Math.ceil(len / 4)).slice(0, len);
	for (const len of [0, 1, 2, 9, 10, 11, 49, 50]) {
		// plaintext up to and including padLength
		const p = await enc(B.m, text(len), B.sn, B.uid);
		check(`plaintext of ${len} chars: payload is 95 bytes`, p.length === 95);
		check(`plaintext of ${len} chars: round trip`, (await dec(B.m, p, B.sn, B.uid)) === text(len));
	}
	for (const len of [51, 100]) {
		// longer than padLength: no length checks, so padding throws
		try {
			await enc(B.m, text(len), B.sn, B.uid);
			check(`plaintext of ${len} chars exceeds padLength`, false);
		} catch (e) {
			check(`plaintext of ${len} chars exceeds padLength`, e instanceof RangeError);
		}
	}
	for (const len of [1, 10, 50, 51, 200]) {
		// the crypto layer accepts any master password length
		const p = await enc(text(len), "secret-pw", B.sn, B.uid);
		check(`master password of ${len} chars: round trip`, (await dec(text(len), p, B.sn, B.uid)) === "secret-pw");
	}
	for (const [len, plain] of [
		[0, ""],
		[1, "a"],
	]) {
		const p = await encrypt(B.m, plain, buildAad(1, "sn", "uid"), len);
		check(`padLength ${len}: payload is ${45 + len} bytes`, p.length === 45 + len);
		check(`padLength ${len}: round trip`, (await decrypt(B.m, p, buildAad(1, "sn", "uid"))) === plain);
	}
	for (const [n, m] of [
		[2, 5],
		[20, 40],
		[255, 255],
	]) {
		// label lengths: minimum, maximum, 1-byte limit
		const a = buildAad(1, "s".repeat(n), "u".repeat(m));
		check(`AAD with ${n}/${m} char labels`, a.length === 3 + n + m && a[1] === n && a[2 + n] === m);
	}

	// ---- Version constants ----
	check("SUPPORTED_VERSIONS is an array", Array.isArray(SUPPORTED_VERSIONS));
	check("CURRENT_VERSION is supported", SUPPORTED_VERSIONS.includes(CURRENT_VERSION));
	check("CURRENT_VERSION is 1", CURRENT_VERSION === 1);

	// ---- Encoding helpers used by the crypto flow ----
	for (let n = 0; n <= 20; n++) {
		const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + 250) % 256);
		const text = base64urlEncode(bytes);
		check(`Base64URL round trip, ${n} bytes`, same(base64urlDecode(text), bytes) && !/[+/=]/.test(text));
	}
	check("127 characters is valid", isValidEncryptedString("A".repeat(127)));
	check("126 characters is invalid", !isValidEncryptedString("A".repeat(126)));
	check("128 characters is invalid", !isValidEncryptedString("A".repeat(128)));
	check("space is invalid", !isValidEncryptedString("A".repeat(126) + " "));
	check("non-ASCII is invalid", !isValidEncryptedString("é".repeat(127)));
	check("null is invalid", !isValidEncryptedString(null));
	const aad = buildAad(1, "ab", "cde12");
	check("AAD length", aad.length === 10);
	check("AAD version and service name length", aad[0] === 1 && aad[1] === 2);
	check("AAD user ID length", aad[4] === 5);

	console.log(`Tests: ${passed + failed} | Passed: ${passed} | Failed: ${failed}`);
})();
