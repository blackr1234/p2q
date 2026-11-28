"use strict";

// Minimal QR encoder: byte mode, error correction level M, fixed version 15 (77x77 modules).
const QR_VERSION = 15;
const QR_SIZE = 77;
const QR_ALIGN = [6, 26, 48, 70];
const QR_BLOCKS = 10;
const QR_EC_LEN = 24;
const QR_TOTAL_CW = 655;
const QR_DATA_CW = QR_TOTAL_CW - QR_BLOCKS * QR_EC_LEN; // 415
const QR_MAX_BYTES = QR_DATA_CW - 3; // 412, minus 20-bit mode/length header

const qrBit = (value, i) => ((value >>> i) & 1) !== 0;

// --- Reed-Solomon over GF(256) ---
function qrGfMul(x, y) {
	let z = 0;
	for (let i = 7; i >= 0; i--) {
		z = (z << 1) ^ ((z >>> 7) * 0x11d);
		z ^= ((y >>> i) & 1) * x;
	}
	return z;
}

function qrRsDivisor(degree) {
	const result = new Array(degree).fill(0);
	result[degree - 1] = 1;
	let root = 1;
	for (let i = 0; i < degree; i++) {
		for (let j = 0; j < degree; j++) {
			result[j] = qrGfMul(result[j], root);
			if (j + 1 < degree) result[j] ^= result[j + 1];
		}
		root = qrGfMul(root, 2);
	}
	return result;
}

function qrRsRemainder(data, divisor) {
	const result = divisor.map(() => 0);
	for (const b of data) {
		const factor = b ^ result.shift();
		result.push(0);
		divisor.forEach((c, i) => {
			result[i] ^= qrGfMul(c, factor);
		});
	}
	return result;
}

// --- Codewords ---
function qrDataCodewords(bytes) {
	const bits = [];
	const push = (value, count) => {
		for (let i = count - 1; i >= 0; i--) bits.push((value >>> i) & 1);
	};
	push(0b0100, 4);
	push(bytes.length, 16);
	bytes.forEach((b) => push(b, 8));
	push(0, Math.min(4, QR_DATA_CW * 8 - bits.length));
	while (bits.length % 8) bits.push(0);
	const codewords = [];
	for (let i = 0; i < bits.length; i += 8) codewords.push(parseInt(bits.slice(i, i + 8).join(""), 2));
	for (let pad = 0xec; codewords.length < QR_DATA_CW; pad ^= 0xec ^ 0x11) codewords.push(pad);
	return codewords;
}

function qrInterleave(data) {
	const shortBlocks = QR_BLOCKS - (QR_TOTAL_CW % QR_BLOCKS);
	const shortLen = Math.floor(QR_TOTAL_CW / QR_BLOCKS) - QR_EC_LEN;
	const divisor = qrRsDivisor(QR_EC_LEN);
	const blocks = [];
	for (let i = 0, k = 0; i < QR_BLOCKS; i++) {
		const len = shortLen + (i < shortBlocks ? 0 : 1);
		const block = data.slice(k, k + len);
		k += len;
		blocks.push({ data: block, ec: qrRsRemainder(block, divisor) });
	}
	const out = [];
	for (let i = 0; i <= shortLen; i++)
		blocks.forEach((b) => {
			if (i < b.data.length) out.push(b.data[i]);
		});
	for (let i = 0; i < QR_EC_LEN; i++) blocks.forEach((b) => out.push(b.ec[i]));
	return out;
}

// --- Function patterns ---
function qrDrawFormat(set, mask) {
	// level M has format bits 00
	let rem = mask;
	for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
	const bits = ((mask << 10) | rem) ^ 0x5412;
	for (let i = 0; i <= 5; i++) set(8, i, qrBit(bits, i));
	set(8, 7, qrBit(bits, 6));
	set(8, 8, qrBit(bits, 7));
	set(7, 8, qrBit(bits, 8));
	for (let i = 9; i < 15; i++) set(14 - i, 8, qrBit(bits, i));
	for (let i = 0; i < 8; i++) set(QR_SIZE - 1 - i, 8, qrBit(bits, i));
	for (let i = 8; i < 15; i++) set(8, QR_SIZE - 15 + i, qrBit(bits, i));
	set(8, QR_SIZE - 8, true);
}

function qrDrawVersion(set) {
	let rem = QR_VERSION;
	for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
	const bits = (QR_VERSION << 12) | rem;
	for (let i = 0; i < 18; i++) {
		const a = QR_SIZE - 11 + (i % 3),
			b = Math.floor(i / 3);
		set(a, b, qrBit(bits, i));
		set(b, a, qrBit(bits, i));
	}
}

function qrFunctionPatterns() {
	const grid = () => Array.from({ length: QR_SIZE }, () => Array(QR_SIZE).fill(false));
	const modules = grid(),
		isFunction = grid();
	const set = (x, y, dark) => {
		if (x < 0 || y < 0 || x >= QR_SIZE || y >= QR_SIZE) return;
		modules[y][x] = dark;
		isFunction[y][x] = true;
	};
	for (let i = 0; i < QR_SIZE; i++) {
		set(6, i, i % 2 === 0);
		set(i, 6, i % 2 === 0);
	}
	[
		[3, 3],
		[QR_SIZE - 4, 3],
		[3, QR_SIZE - 4],
	].forEach(([cx, cy]) => {
		for (let dy = -4; dy <= 4; dy++) {
			for (let dx = -4; dx <= 4; dx++) {
				const dist = Math.max(Math.abs(dx), Math.abs(dy));
				set(cx + dx, cy + dy, dist !== 2 && dist !== 4);
			}
		}
	});
	const last = QR_ALIGN.length - 1;
	QR_ALIGN.forEach((cx, i) =>
		QR_ALIGN.forEach((cy, j) => {
			if ((i === 0 && (j === 0 || j === last)) || (i === last && j === 0)) return;
			for (let dy = -2; dy <= 2; dy++) {
				for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
			}
		}),
	);
	qrDrawFormat(set, 0);
	qrDrawVersion(set);
	return { modules, isFunction };
}

function qrPlaceData(modules, isFunction, codewords) {
	let i = 0;
	for (let right = QR_SIZE - 1; right >= 1; right -= 2) {
		if (right === 6) right = 5;
		for (let vert = 0; vert < QR_SIZE; vert++) {
			for (let j = 0; j < 2; j++) {
				const x = right - j;
				const y = ((right + 1) & 2) === 0 ? QR_SIZE - 1 - vert : vert;
				if (!isFunction[y][x] && i < codewords.length * 8) {
					modules[y][x] = qrBit(codewords[i >>> 3], 7 - (i & 7));
					i++;
				}
			}
		}
	}
}

// --- Masking ---
function qrMaskBit(mask, x, y) {
	switch (mask) {
		case 0:
			return (x + y) % 2 === 0;
		case 1:
			return y % 2 === 0;
		case 2:
			return x % 3 === 0;
		case 3:
			return (x + y) % 3 === 0;
		case 4:
			return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
		case 5:
			return ((x * y) % 2) + ((x * y) % 3) === 0;
		case 6:
			return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
		default:
			return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
	}
}

function qrPenalty(m) {
	let score = 0,
		dark = 0;
	const lines = [];
	for (let i = 0; i < QR_SIZE; i++) {
		lines.push(m[i].map(Number).join(""));
		lines.push(m.map((row) => Number(row[i])).join(""));
	}
	for (const line of lines) {
		line.match(/0+|1+/g).forEach((run) => {
			if (run.length >= 5) score += run.length - 2;
		});
		score += 40 * (line.match(/(?=10111010000|00001011101)/g) || []).length;
	}
	for (let y = 0; y < QR_SIZE; y++) {
		for (let x = 0; x < QR_SIZE; x++) {
			if (m[y][x]) dark++;
			if (
				x < QR_SIZE - 1 &&
				y < QR_SIZE - 1 &&
				m[y][x] === m[y][x + 1] &&
				m[y][x] === m[y + 1][x] &&
				m[y][x] === m[y + 1][x + 1]
			)
				score += 3;
		}
	}
	return score + Math.floor(Math.abs((dark * 100) / (QR_SIZE * QR_SIZE) - 50) / 5) * 10;
}

// Returns a QR_SIZE x QR_SIZE boolean matrix (true = dark). Throws if the text is too long.
function qrEncode(text) {
	const bytes = new TextEncoder().encode(text);
	if (bytes.length > QR_MAX_BYTES) {
		throw new Error(`The URL is ${bytes.length} bytes; the QR code holds at most ${QR_MAX_BYTES}.`);
	}
	const { modules, isFunction } = qrFunctionPatterns();
	qrPlaceData(modules, isFunction, qrInterleave(qrDataCodewords(Array.from(bytes))));
	let best = null,
		bestScore = Infinity;
	for (let mask = 0; mask < 8; mask++) {
		const m = modules.map((row, y) => row.map((v, x) => v !== (!isFunction[y][x] && qrMaskBit(mask, x, y))));
		qrDrawFormat((x, y, dark) => {
			m[y][x] = dark;
		}, mask);
		const score = qrPenalty(m);
		if (score < bestScore) {
			best = m;
			bestScore = score;
		}
	}
	return best;
}
