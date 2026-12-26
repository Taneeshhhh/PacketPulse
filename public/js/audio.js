// Soft pings pitched by protocol. Off until asked for, which browsers require anyway.
const NOTES = { tcp: [523, 587, 659], udp: [784, 880, 988], dns: [1175, 1319], icmp: [330, 392] };
let ctx, out, last = 0;

export const sonar = {
  on: false,
  toggle() {
    this.on = !this.on;
    if (this.on && !ctx) {
      ctx = new AudioContext();
      out = ctx.createGain();
      out.gain.value = 0.5;
      out.connect(ctx.destination);
    }
    if (ctx) this.on ? ctx.resume() : ctx.suspend();
    return this.on;
  },
  ping(p) {
    if (!this.on || ctx.currentTime - last < 0.05) return;
    const t = (last = ctx.currentTime), icmp = p.proto === "icmp", length = icmp ? 0.7 : p.proto === "dns" ? 0.16 : 0.07;
    const osc = ctx.createOscillator(), gain = ctx.createGain(), pan = ctx.createStereoPanner(), notes = NOTES[p.proto];
    osc.type = p.proto === "udp" ? "triangle" : "sine";
    osc.frequency.setValueAtTime(notes[(p.dport + p.sport) % notes.length] * (p.dir === "in" ? 0.75 : 1), t);
    if (icmp) osc.frequency.exponentialRampToValueAtTime(notes[0] * 0.7, t + length);
    gain.gain.setValueAtTime(0.0001, t);
    gain.gain.exponentialRampToValueAtTime(icmp ? 0.16 : 0.08, t + 0.006);
    gain.gain.exponentialRampToValueAtTime(0.0001, t + length);
    pan.pan.value = p.dir === "in" ? 0.35 : -0.35;
    osc.connect(gain).connect(pan).connect(out);
    osc.start(t);
    osc.stop(t + length + 0.02);
  },
};
