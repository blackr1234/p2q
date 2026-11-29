/* qr-reader.js: dependency-free QR decoder, locked to Version 15 (77x77 modules). */
(function (global) {
	"use strict";
	const N = 77,
		ALIGN = [6, 26, 48, 70];
	// ec = EC codewords per block, g = [[blockCount, dataCodewordsPerBlock], ...]
	const EC = {
		L: {
			ec: 22,
			g: [
				[5, 87],
				[1, 88],
			],
		},
		M: {
			ec: 24,
			g: [
				[5, 41],
				[5, 42],
			],
		},
		Q: {
			ec: 30,
			g: [
				[5, 24],
				[7, 25],
			],
		},
		H: {
			ec: 24,
			g: [
				[11, 12],
				[7, 13],
			],
		},
	};
	const LEVEL_BY_BITS = { 1: "L", 0: "M", 3: "Q", 2: "H" };

	/* ---------- GF(256) + Reed-Solomon ---------- */
	const EXP = new Uint8Array(512),
		LOG = new Uint8Array(256);
	for (let i = 0, x = 1; i < 255; i++) {
		EXP[i] = x;
		LOG[x] = i;
		x <<= 1;
		if (x & 256) x ^= 0x11d;
	}
	for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
	const mul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
	const div = (a, b) => (a ? EXP[LOG[a] + 255 - LOG[b]] : 0);

	// Corrects r in place. Returns number of corrected bytes, or -1 if unrecoverable.
	function rsDecode(r, t) {
		const n = r.length,
			S = [];
		let bad = false;
		for (let i = 0; i < t; i++) {
			let s = 0;
			for (let k = 0; k < n; k++) s = mul(s, EXP[i]) ^ r[k];
			S.push(s);
			if (s) bad = true;
		}
		if (!bad) return 0;
		let C = [1],
			B = [1],
			L = 0,
			m = 1,
			b = 1; // Berlekamp-Massey
		for (let k = 0; k < t; k++) {
			let d = S[k];
			for (let i = 1; i <= L; i++) d ^= mul(C[i] || 0, S[k - i] || 0);
			if (!d) {
				m++;
				continue;
			}
			const T = C.slice(),
				f = div(d, b);
			while (C.length < B.length + m) C.push(0);
			for (let i = 0; i < B.length; i++) C[i + m] ^= mul(f, B[i]);
			if (2 * L <= k) {
				L = k + 1 - L;
				B = T;
				b = d;
				m = 1;
			} else m++;
		}
		const pos = []; // Chien search
		for (let p = 0; p < n; p++) {
			let v = 0;
			for (let i = 0; i < C.length; i++) v ^= mul(C[i], EXP[((255 - p) * i) % 255]);
			if (!v) pos.push(p);
		}
		if (pos.length !== L || !L) return -1;
		const Om = []; // error evaluator
		for (let i = 0; i < t; i++) {
			let v = 0;
			for (let j = 0; j <= i; j++) v ^= mul(S[j], C[i - j] || 0);
			Om.push(v);
		}
		for (const p of pos) {
			// Forney
			const xi = (255 - p) % 255;
			let num = 0,
				den = 0;
			for (let i = 0; i < t; i++) num ^= mul(Om[i], EXP[(xi * i) % 255]);
			for (let i = 1; i < C.length; i += 2) den ^= mul(C[i], EXP[(xi * (i - 1)) % 255]);
			if (!den) return -1;
			r[n - 1 - p] ^= mul(EXP[p % 255], div(num, den));
		}
		for (let i = 0; i < t; i++) {
			// verify
			let s = 0;
			for (let k = 0; k < n; k++) s = mul(s, EXP[i]) ^ r[k];
			if (s) return -1;
		}
		return L;
	}

	/* ---------- Matrix -> bytes ---------- */
	const pc = (x) => {
		let c = 0;
		while (x) {
			c += x & 1;
			x >>= 1;
		}
		return c;
	};
	const FMT = [];
	for (let d = 0; d < 32; d++) {
		let v = d << 10;
		for (let i = 14; i >= 10; i--) if ((v >> i) & 1) v ^= 0x537 << (i - 10);
		FMT.push([((d << 10) | v) ^ 0x5412, d]);
	}

	function readFormat(get) {
		const A = [],
			Bp = [];
		for (let i = 0; i <= 5; i++) A.push([i, 8]);
		A.push([7, 8], [8, 8], [8, 7]);
		for (let j = 5; j >= 0; j--) A.push([8, j]);
		for (let j = N - 1; j >= N - 7; j--) Bp.push([8, j]);
		for (let i = N - 8; i < N; i++) Bp.push([i, 8]);
		let a = 0,
			b = 0;
		for (const [x, y] of A) a = (a << 1) | get(x, y);
		for (const [x, y] of Bp) b = (b << 1) | get(x, y);
		let best = null,
			bd = 4;
		for (const [code, d] of FMT)
			for (const v of [a, b]) {
				const h = pc(code ^ v);
				if (h < bd) {
					bd = h;
					best = d;
				}
			}
		return best;
	}

	let FUNC = null;
	function funcMap() {
		if (FUNC) return FUNC;
		const f = Array.from({ length: N }, () => new Uint8Array(N));
		const fill = (r0, r1, c0, c1) => {
			for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) f[r][c] = 1;
		};
		fill(0, 8, 0, 8);
		fill(0, 8, N - 8, N - 1);
		fill(N - 8, N - 1, 0, 8); // finders + format
		fill(6, 6, 0, N - 1);
		fill(0, N - 1, 6, 6); // timing
		for (const r of ALIGN)
			for (const c of ALIGN) {
				if ((r === 6 && c === 6) || (r === 6 && c === 70) || (r === 70 && c === 6)) continue;
				fill(r - 2, r + 2, c - 2, c + 2);
			}
		fill(0, 5, N - 11, N - 9);
		fill(N - 11, N - 9, 0, 5); // version info
		return (FUNC = f);
	}

	const MASKS = [
		(i, j) => (i + j) % 2 === 0,
		(i) => i % 2 === 0,
		(i, j) => j % 3 === 0,
		(i, j) => (i + j) % 3 === 0,
		(i, j) => (((i / 2) | 0) + ((j / 3) | 0)) % 2 === 0,
		(i, j) => ((i * j) % 2) + ((i * j) % 3) === 0,
		(i, j) => (((i * j) % 2) + ((i * j) % 3)) % 2 === 0,
		(i, j) => (((i + j) % 2) + ((i * j) % 3)) % 2 === 0,
	];

	function decodeMatrix(m) {
		const fmt = readFormat((x, y) => m[y][x]);
		if (fmt === null) throw new Error("Format information unreadable");
		const level = LEVEL_BY_BITS[fmt >> 3],
			mask = fmt & 7,
			lv = EC[level],
			F = funcMap();
		const cw = [];
		let cur = 0,
			nb = 0,
			up = true;
		for (let x = N - 1; x > 0; x -= 2) {
			if (x === 6) x = 5;
			for (let k = 0; k < N; k++) {
				const r = up ? N - 1 - k : k;
				for (let dx = 0; dx < 2; dx++) {
					const c = x - dx;
					if (F[r][c]) continue;
					cur = (cur << 1) | (m[r][c] ^ (MASKS[mask](r, c) ? 1 : 0));
					if (++nb === 8) {
						cw.push(cur);
						cur = 0;
						nb = 0;
					}
				}
			}
			up = !up;
		}
		const blocks = [];
		for (const [cnt, dl] of lv.g) for (let i = 0; i < cnt; i++) blocks.push({ d: dl, a: [] });
		const maxD = Math.max(...blocks.map((b) => b.d));
		let p = 0;
		for (let i = 0; i < maxD; i++) for (const b of blocks) if (i < b.d) b.a.push(cw[p++]);
		for (let i = 0; i < lv.ec; i++) for (const b of blocks) b.a.push(cw[p++]);
		const data = [];
		let fixed = 0;
		for (const b of blocks) {
			const n = rsDecode(b.a, lv.ec);
			if (n < 0) throw new Error("Too many errors for Reed-Solomon to correct");
			fixed += n;
			data.push(...b.a.slice(0, b.d));
		}
		const bytes = Uint8Array.from(data);
		return {
			version: 15,
			ecLevel: level,
			mask,
			errorsCorrected: fixed,
			dataCodewords: bytes,
			text: parseBits(bytes),
		};
	}

	/* ---------- Bit stream -> text ---------- */
	const AN = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
	const ECI = { 3: "iso-8859-1", 20: "shift_jis", 26: "utf-8", 27: "ascii", 28: "big5", 29: "gb18030", 30: "euc-kr" };
	function bytesToText(b, eci) {
		try {
			if (ECI[eci]) return new TextDecoder(ECI[eci]).decode(b);
		} catch (e) {}
		try {
			return new TextDecoder("utf-8", { fatal: true }).decode(b);
		} catch (e) {
			return new TextDecoder("iso-8859-1").decode(b);
		}
	}
	function parseBits(data) {
		let pos = 0;
		const total = data.length * 8;
		const rd = (n) => {
			let v = 0;
			for (let i = 0; i < n; i++, pos++) v = (v << 1) | ((data[pos >> 3] >> (7 - (pos & 7))) & 1);
			return v;
		};
		let out = "",
			eci = null;
		while (pos + 4 <= total) {
			const mode = rd(4);
			if (mode === 0) break;
			if (mode === 1) {
				let n = rd(12);
				for (; n >= 3; n -= 3) out += String(rd(10)).padStart(3, "0");
				if (n === 2) out += String(rd(7)).padStart(2, "0");
				else if (n === 1) out += rd(4);
			} else if (mode === 2) {
				let n = rd(11);
				for (; n >= 2; n -= 2) {
					const v = rd(11);
					out += AN[(v / 45) | 0] + AN[v % 45];
				}
				if (n) out += AN[rd(6)];
			} else if (mode === 4) {
				const n = rd(16),
					b = new Uint8Array(n);
				for (let i = 0; i < n; i++) b[i] = rd(8);
				out += bytesToText(b, eci);
			} else if (mode === 8) {
				const n = rd(10),
					b = new Uint8Array(n * 2);
				for (let i = 0; i < n; i++) {
					const v = rd(13);
					let c = (((v / 0xc0) | 0) << 8) | (v % 0xc0);
					c += c < 0x1f00 ? 0x8140 : 0xc140;
					b[2 * i] = c >> 8;
					b[2 * i + 1] = c & 255;
				}
				out += bytesToText(b, 20);
			} else if (mode === 7) {
				const b0 = rd(8);
				eci = !(b0 & 128) ? b0 : (b0 & 192) === 128 ? ((b0 & 63) << 8) | rd(8) : ((b0 & 31) << 16) | rd(16);
			} else if (mode === 3) rd(16);
			else if (mode === 9) rd(8);
			else if (mode !== 5) throw new Error("Unknown mode indicator " + mode);
		}
		return out;
	}

	/* ---------- Image -> module matrix ---------- */
	function binarize(rgba, w, h) {
		const g = new Uint8Array(w * h),
			W = w + 1,
			I = new Float64Array(W * (h + 1));
		for (let i = 0; i < w * h; i++) g[i] = (rgba[4 * i] * 77 + rgba[4 * i + 1] * 150 + rgba[4 * i + 2] * 29) >> 8;
		for (let y = 0; y < h; y++) {
			let s = 0;
			for (let x = 0; x < w; x++) {
				s += g[y * w + x];
				I[(y + 1) * W + x + 1] = I[y * W + x + 1] + s;
			}
		}
		const r = Math.max(8, (Math.min(w, h) / 16) | 0),
			bin = new Uint8Array(w * h);
		for (let y = 0; y < h; y++) {
			const y0 = Math.max(0, y - r),
				y1 = Math.min(h, y + r + 1);
			for (let x = 0; x < w; x++) {
				const x0 = Math.max(0, x - r),
					x1 = Math.min(w, x + r + 1);
				const mean =
					(I[y1 * W + x1] - I[y0 * W + x1] - I[y1 * W + x0] + I[y0 * W + x0]) / ((x1 - x0) * (y1 - y0));
				bin[y * w + x] = g[y * w + x] < mean * 0.92 ? 1 : 0;
			}
		}
		return bin;
	}

	function runsOf(get, len) {
		const R = [];
		let s = 0,
			v = get(0);
		for (let i = 1; i <= len; i++) {
			const c = i < len ? get(i) : -1;
			if (c !== v) {
				R.push([v, s, i - s]);
				s = i;
				v = c;
			}
		}
		return R;
	}
	function ratio(c) {
		const t = c[0] + c[1] + c[2] + c[3] + c[4];
		if (t < 7) return 0;
		const m = t / 7,
			v = m * 0.75;
		return Math.abs(c[0] - m) < v &&
			Math.abs(c[1] - m) < v &&
			Math.abs(c[2] - 3 * m) < 1.5 * m &&
			Math.abs(c[3] - m) < v &&
			Math.abs(c[4] - m) < v
			? m
			: 0;
	}
	function patterns(get, len) {
		const R = runsOf(get, len),
			out = [];
		for (let i = 0; i + 4 < R.length; i++) {
			if (!R[i][0]) continue;
			const ms = ratio([0, 1, 2, 3, 4].map((k) => R[i + k][2]));
			if (ms) out.push({ pos: R[i + 2][1] + R[i + 2][2] / 2, ms });
		}
		return out;
	}

	function findFinders(B, w, h) {
		const cl = [],
			cols = new Map();
		const near = (L, p, ms) => {
			let b = null,
				bd = 3.5 * ms;
			for (const q of L) {
				const d = Math.abs(q.pos - p);
				if (d < bd) {
					bd = d;
					b = q;
				}
			}
			return b;
		};
		for (let y = 0; y < h; y++) {
			for (const a of patterns((i) => B[y * w + i], w)) {
				const x = Math.round(a.pos);
				if (!cols.has(x))
					cols.set(
						x,
						patterns((j) => B[j * w + x], h),
					);
				const V = near(cols.get(x), y, a.ms);
				if (!V) continue;
				const y2 = Math.min(h - 1, Math.round(V.pos));
				const H2 = near(
					patterns((i) => B[y2 * w + i], w),
					a.pos,
					a.ms,
				);
				if (!H2) continue;
				const cx = H2.pos,
					cy = V.pos,
					ms = (H2.ms + V.ms) / 2;
				const c = cl.find((k) => Math.hypot(k.x - cx, k.y - cy) < k.ms * 2);
				if (c) {
					c.x = (c.x * c.n + cx) / (c.n + 1);
					c.y = (c.y * c.n + cy) / (c.n + 1);
					c.ms = (c.ms * c.n + ms) / (c.n + 1);
					c.n++;
				} else cl.push({ x: cx, y: cy, ms, n: 1 });
			}
		}
		return cl.sort((a, b) => b.n - a.n).slice(0, 6);
	}

	function pickTriple(cl) {
		let best = null,
			bs = 0.4;
		for (let i = 0; i < cl.length; i++)
			for (let j = i + 1; j < cl.length; j++)
				for (let k = j + 1; k < cl.length; k++) {
					const t = [cl[i], cl[j], cl[k]];
					const d = [
						Math.hypot(t[0].x - t[1].x, t[0].y - t[1].y),
						Math.hypot(t[1].x - t[2].x, t[1].y - t[2].y),
						Math.hypot(t[0].x - t[2].x, t[0].y - t[2].y),
					].sort((a, b) => a - b);
					const mss = t.map((q) => q.ms),
						sz = (Math.max(...mss) - Math.min(...mss)) / Math.min(...mss);
					const s = Math.abs(d[0] - d[1]) / d[1] + Math.abs(d[2] - d[1] * Math.SQRT2) / d[2] + sz;
					if (s < bs) {
						bs = s;
						best = t;
					}
				}
		return best;
	}

	function homography(src, dst) {
		const A = [];
		for (let i = 0; i < 4; i++) {
			const [x, y] = src[i],
				[u, v] = dst[i];
			A.push([x, y, 1, 0, 0, 0, -x * u, -y * u, u], [0, 0, 0, x, y, 1, -x * v, -y * v, v]);
		}
		for (let c = 0; c < 8; c++) {
			let p = c;
			for (let r = c + 1; r < 8; r++) if (Math.abs(A[r][c]) > Math.abs(A[p][c])) p = r;
			[A[c], A[p]] = [A[p], A[c]];
			for (let r = 0; r < 8; r++)
				if (r !== c) {
					const f = A[r][c] / A[c][c];
					for (let k = c; k < 9; k++) A[r][k] -= f * A[c][k];
				}
		}
		const h = A.map((row, i) => row[8] / row[i]);
		return (x, y) => {
			const d = h[6] * x + h[7] * y + 1;
			return [(h[0] * x + h[1] * y + h[2]) / d, (h[3] * x + h[4] * y + h[5]) / d];
		};
	}

	function sampleGrid(B, w, h) {
		const f = pickTriple(findFinders(B, w, h));
		if (!f) throw new Error("No QR finder patterns found");
		const d = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
		const dd = [d(f[0], f[1]), d(f[1], f[2]), d(f[0], f[2])];
		const tl = [f[2], f[0], f[1]][dd.indexOf(Math.max(...dd))]; // vertex opposite the longest side
		const o = f.filter((q) => q !== tl);
		const cross = (o[0].x - tl.x) * (o[1].y - tl.y) - (o[0].y - tl.y) * (o[1].x - tl.x);
		const tr = cross > 0 ? o[0] : o[1],
			bl = cross > 0 ? o[1] : o[0];
		const ex = [(tr.x - tl.x) / 70, (tr.y - tl.y) / 70],
			ey = [(bl.x - tl.x) / 70, (bl.y - tl.y) / 70];
		const P = (u, v) => [
			tl.x + (u - 3.5) * ex[0] + (v - 3.5) * ey[0],
			tl.y + (u - 3.5) * ex[1] + (v - 3.5) * ey[1],
		];
		const px = (x, y) => {
			x = Math.round(x);
			y = Math.round(y);
			return x < 0 || y < 0 || x >= w || y >= h ? 0 : B[y * w + x];
		};
		const apScore = (ou, ov) => {
			let s = 0;
			for (let r = -2; r <= 2; r++)
				for (let c = -2; c <= 2; c++) {
					const [x, y] = P(70.5 + ou + c, 70.5 + ov + r);
					if (px(x, y) === (Math.max(Math.abs(r), Math.abs(c)) !== 1 ? 1 : 0)) s++;
				}
			return s;
		};
		const search = (cu, cv, rng, st) => {
			let b = -1,
				bu = cu,
				bv = cv;
			for (let a = -rng; a <= rng; a += st)
				for (let e = -rng; e <= rng; e += st) {
					const s = apScore(cu + a, cv + e);
					if (s > b) {
						b = s;
						bu = cu + a;
						bv = cv + e;
					}
				}
			return [bu, bv, b];
		};
		let [ou, ov] = search(0, 0, 4, 0.5),
			sc;
		[ou, ov, sc] = search(ou, ov, 0.5, 0.125);
		const src = [
				[3.5, 3.5],
				[73.5, 3.5],
				[3.5, 73.5],
			],
			dst = [
				[tl.x, tl.y],
				[tr.x, tr.y],
				[bl.x, bl.y],
			];
		if (sc >= 21) {
			src.push([70.5, 70.5]);
			dst.push(P(70.5 + ou, 70.5 + ov));
		} else {
			src.push([73.5, 73.5]);
			dst.push(P(73.5, 73.5));
		}
		const H = homography(src, dst),
			m = [],
			q = 0.25;
		for (let r = 0; r < N; r++) {
			m.push(new Uint8Array(N));
			for (let c = 0; c < N; c++) {
				let v = 0;
				for (const [a, b] of [
					[0, 0],
					[q, 0],
					[-q, 0],
					[0, q],
					[0, -q],
				]) {
					const [x, y] = H(c + 0.5 + a, r + 0.5 + b);
					v += px(x, y);
				}
				m[r][c] = v >= 3 ? 1 : 0;
			}
		}
		return m;
	}

	function decodeImageData(rgba, w, h) {
		const B = binarize(rgba, w, h),
			inv = B.map((v) => 1 - v);
		let err = null;
		for (const bin of [B, inv]) {
			let m;
			try {
				m = sampleGrid(bin, w, h);
			} catch (e) {
				err = err || e;
				continue;
			}
			const t = Array.from(m, (row, r) => Uint8Array.from(row, (_, c) => m[c][r])); // also try a mirrored code
			for (const g of [m, t]) {
				try {
					return decodeMatrix(g);
				} catch (e) {
					err = e;
				}
			}
		}
		throw err || new Error("Could not decode QR code");
	}

	async function decodeFile(file) {
		const bmp = await createImageBitmap(file);
		const s = Math.min(1, 2000 / Math.max(bmp.width, bmp.height));
		const w = Math.round(bmp.width * s),
			h = Math.round(bmp.height * s);
		const cv = document.createElement("canvas");
		cv.width = w;
		cv.height = h;
		const ctx = cv.getContext("2d", { willReadFrequently: true });
		ctx.fillStyle = "#fff";
		ctx.fillRect(0, 0, w, h);
		ctx.drawImage(bmp, 0, 0, w, h);
		return decodeImageData(ctx.getImageData(0, 0, w, h).data, w, h);
	}

	global.QRReader = { decodeFile, decodeImageData, decodeMatrix };
})(window);
