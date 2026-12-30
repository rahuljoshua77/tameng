(() => {
  const say = t => { document.getElementById("state").textContent = t; };
  const token = document.body.dataset.token, bits = +document.body.dataset.bits;
  const K = new Uint32Array(64), H = new Uint32Array(8);
  for (let n = 2, i = 0; i < 64; n++) {
    let prime = true;
    for (let d = 2; d * d <= n; d++) if (n % d === 0) { prime = false; break; }
    if (!prime) continue;
    const part = x => (x - Math.floor(x)) * 4294967296;
    if (i < 8) H[i] = part(Math.sqrt(n));
    K[i++] = part(Math.cbrt(n));
  }
  const W = new Uint32Array(64);
  // SHA-256 of a text shorter than 120 characters; returns the first word.
  const hash = text => {
    const blocks = text.length < 56 ? 1 : 2, M = new Uint32Array(16 * blocks);
    for (let i = 0; i < text.length; i++) M[i >> 2] |= text.charCodeAt(i) << (24 - (i & 3) * 8);
    M[text.length >> 2] |= 0x80 << (24 - (text.length & 3) * 8);
    M[M.length - 1] = text.length * 8;
    const S = Uint32Array.from(H);
    for (let at = 0; at < M.length; at += 16) {
      for (let i = 0; i < 16; i++) W[i] = M[at + i];
      for (let i = 16; i < 64; i++) {
        const a = W[i - 15], b = W[i - 2];
        W[i] = W[i - 16] + W[i - 7] + ((a >>> 7 | a << 25) ^ (a >>> 18 | a << 14) ^ a >>> 3) + ((b >>> 17 | b << 15) ^ (b >>> 19 | b << 13) ^ b >>> 10);
      }
      let [a, b, c, d, e, f, g, h] = S;
      for (let i = 0; i < 64; i++) {
        const x = h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + (e & f ^ ~e & g) + K[i] + W[i] | 0;
        const y = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + (a & b ^ a & c ^ b & c) | 0;
        h = g; g = f; f = e; e = d + x | 0; d = c; c = b; b = a; a = x + y | 0;
      }
      S[0] += a; S[1] += b; S[2] += c; S[3] += d; S[4] += e; S[5] += f; S[6] += g; S[7] += h;
    }
    return S[0];
  };
  // A browser says so itself when a program steers it. That is easy to hide, and
  // most programs do not take the trouble.
  if (navigator.webdriver) {
    document.cookie = "tameng_pass=robot; path=/; max-age=600; samesite=lax";
    return say("This page does not open in an automated browser.");
  }
  let n = 0;
  const work = () => {
    for (const end = performance.now() + 40; performance.now() < end;) {
      for (let i = 0; i < 500; i++, n++) {
        if (hash(token + "." + n) >>> (32 - bits) === 0) {
          document.cookie = "tameng_pass=" + token + "." + n + "; path=/; max-age=43200; samesite=lax" + (location.protocol === "https:" ? "; secure" : "");
          if (!document.cookie.includes("tameng_pass=")) return say("Please allow cookies for this site, then reload the page.");
          return location.reload();
        }
      }
    }
    setTimeout(work);
  };
  work();
})();
