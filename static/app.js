"use strict";

const byId = (id) => document.getElementById(id);
const token = document.querySelector('meta[name="csrf-token"]').content;
const states = {
  NOT_STARTED: "Belum dimulai",
  VOTING_OPEN: "Voting dibuka",
  READY_FOR_TALLY: "Siap dihitung",
  COMPLETED: "Selesai",
};
let election = null;
let busy = false;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function notice(message, error = false) {
  byId("notice").textContent = message;
  byId("notice").dataset.error = String(error);
}

function setControls() {
  const status = election?.state;
  byId("start").disabled = busy || status !== "NOT_STARTED";
  byId("demo").disabled = busy || !status;
  byId("reset").disabled = busy || !election?.election_id;
  byId("vote-fields").disabled = busy || status !== "VOTING_OPEN";
  byId("tally").disabled = busy || status !== "READY_FOR_TALLY";
  byId("tally").hidden = status === "COMPLETED";
  byId("continue").hidden = status !== "VOTING_OPEN";
  byId("view-result").hidden = !["READY_FOR_TALLY", "COMPLETED"].includes(status);
  document.querySelectorAll("[data-scenario]").forEach((button) => { button.disabled = busy; });
}

function detail(label, value) {
  const wrapper = element("details");
  const short = value.length > 24 ? value.slice(0, 16) + "…" : value;
  wrapper.append(element("summary", label + " · " + short));
  const line = element("p");
  line.append(element("code", value));
  wrapper.append(line);
  const copy = element("button", "Salin");
  copy.type = "button";
  if (!navigator.clipboard) copy.hidden = true;
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(value);
      copy.textContent = "Tersalin";
    } catch {
      copy.textContent = "Salin manual";
    }
  });
  wrapper.append(copy);
  return wrapper;
}

function point(label, value) {
  if (!value) return element("p", label + " belum tersedia.", "muted");
  if (value.identity) return detail(label, "O");
  const wrapper = element("details");
  wrapper.append(element("summary", label + " · x " + value.x.slice(0, 12) + "…"));
  wrapper.append(detail("x", value.x), detail("y", value.y));
  return wrapper;
}

function renderResult(result) {
  const output = byId("tally-output");
  output.replaceChildren();
  if (!result) return;
  const steps = element("ol");
  for (const step of ["Kumpulkan ciphertext sah", "Agregasi C1 menjadi R", "Agregasi C2 menjadi S",
    "Dekripsi agregat", "Cocokkan hasil dengan kelipatan G"]) {
    steps.append(element("li", step));
  }
  output.append(steps, point("R", result.r), point("S", result.s));
  output.append(element("p", "S - dR = " + result.a + "G" + (result.a === 0 ? " (O)" : ""), "formula"));
  const candidates = element("div", undefined, "grid");
  for (const [name, count, percent] of [["A", result.a, result.percent_a], ["B", result.b, result.percent_b]]) {
    const card = element("div", undefined, "panel");
    const label = "Kandidat " + name + " · " + count + " suara (" + percent.toLocaleString("id-ID") + "%)";
    const meter = element("meter");
    meter.max = 100;
    meter.value = percent;
    meter.setAttribute("aria-label", label);
    card.append(element("strong", label), meter);
    candidates.append(card);
  }
  output.append(candidates, element("p", "Total ballot sah: " + result.total + " · " +
    (result.winner ? "Pemenang: Kandidat " + result.winner : "Hasil seri")));
}

function render(data) {
  const oldId = election?.election_id;
  election = data;
  for (const field of ["registered", "accepted", "rejected"]) byId(field).textContent = data[field];
  byId("status").textContent = states[data.state];
  byId("election-id").textContent = data.election_id ?? "Belum tersedia";
  byId("progress").max = data.registered;
  byId("progress").value = data.accepted;
  byId("progress-label").textContent = data.accepted + " dari " + data.registered + " pemilih";
  const list = byId("voter-status");
  list.replaceChildren(...data.voters.map((voter) =>
    element("li", voter.id + " · " + (voter.voted ? "Sudah memilih" : "Belum memilih"))));
  const select = byId("voter-select");
  const previousVoter = oldId === data.election_id ? select.value : "";
  select.replaceChildren(new Option("Pilih ID pemilih", ""), ...data.voters
    .filter((voter) => !voter.voted).map((voter) => new Option(voter.id, voter.id)));
  select.value = Array.from(select.options).some((option) => option.value === previousVoter) ? previousVoter : "";
  if (oldId !== data.election_id) {
    byId("vote-form").reset();
    byId("vote-feedback").textContent = data.state === "VOTING_OPEN" ? "Pilih pemilih dan kandidat." : "Sesi demo selesai.";
  }
  if (data.state === "NOT_STARTED") byId("vote-feedback").textContent = "Mulai sesi untuk memilih.";
  byId("public-points").replaceChildren(point("Generator G", data.generator), point("Kunci publik Q", data.authority_key));
  const latest = data.latest;
  byId("ciphertext").replaceChildren(point("C1", latest?.c1), point("C2", latest?.c2));
  byId("verification").replaceChildren(...(latest ? [
    element("p", "Ballot " + latest.voter_id + " · " + (latest.verified ? "Signature valid" : "Signature ditolak"), "passed"),
    detail("Digest SHA-256", latest.digest), detail("Signature", latest.signature),
    point("Kunci verifikasi", latest.verification_key),
  ] : [element("p", "Bukti akan tampil setelah ballot diterima.", "muted")]));
  renderResult(data.result);
  setControls();
}

async function request(path, payload) {
  const config = payload === undefined ? {} : {
    method: "POST",
    headers: {"Content-Type": "application/json", "X-CSRF-Token": token},
    body: JSON.stringify(payload),
  };
  const response = await fetch("/api/" + path, config);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message ?? "Permintaan gagal.");
  return data;
}

async function action(operation, pending, onError) {
  if (busy) return;
  busy = true;
  setControls();
  notice(pending);
  try {
    await operation();
  } catch (error) {
    if (onError) onError(error);
    try {
      render(await request("election"));
    } catch {
      // Preserve the last known snapshot when the server is unavailable.
    }
    notice(error.message, true);
  } finally {
    busy = false;
    setControls();
  }
}

function confirmAction(title, message) {
  const dialog = byId("confirm-dialog");
  byId("confirm-title").textContent = title;
  byId("confirm-message").textContent = message;
  dialog.returnValue = "cancel";
  dialog.showModal();
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "confirm"), {once: true});
  });
}

function mutate(route, payload, message, section) {
  return action(async () => {
    render(await request("election/" + route, payload));
    notice(message);
    if (section) location.hash = section;
  }, "Memproses permintaan…");
}

byId("start").addEventListener("click", () => mutate("start", {}, "Pemilihan dibuka.", "voting"));
byId("tally").addEventListener("click", () => mutate("tally", {election_id: election.election_id}, "Tally selesai.", "results"));
byId("reset").addEventListener("click", async () => {
  const payload = {election_id: election.election_id, revision: election.revision, confirm: true};
  if (await confirmAction("Reset pemilihan?", "Ballot lama akan dihapus dan sesi baru akan dibuka.")) {
    mutate("reset", payload, "Sesi baru siap.", "dashboard");
  }
});
byId("demo").addEventListener("click", async () => {
  const payload = {election_id: election.election_id, revision: election.revision};
  if (payload.election_id) {
    if (!await confirmAction("Ganti sesi dengan demo?", "Demo akan mengganti sesi pemilihan yang sedang aktif.")) return;
    payload.confirm = true;
  }
  mutate("demo", payload, "Demo selesai. Hasil berasal dari lima ballot sah.", "results");
});
byId("vote-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const fields = new FormData(event.currentTarget);
  const payload = {election_id: election.election_id, voter_id: fields.get("voter"), candidate: fields.get("candidate")};
  if (!await confirmAction("Kirim surat suara?", "Pilihan ini akan dikirim untuk " + payload.voter_id + ".")) return;
  await action(async () => {
    render(await request("election/votes", payload));
    byId("vote-form").reset();
    byId("vote-feedback").textContent = "Pilihan dikonfirmasi → EC ElGamal → SHA-256 → ECDSA → signature terverifikasi → ballot diterima.";
    notice("Ballot diterima.");
  }, "Mengirim ballot ke backend…", (error) => {
    byId("vote-feedback").textContent = "Ballot ditolak. " + error.message;
  });
});
document.querySelectorAll("[data-scenario]").forEach((button) => {
  button.addEventListener("click", () => {
    const output = byId("lab-output");
    output.textContent = "Memeriksa fixture sintetis…";
    action(async () => {
      const report = await request("lab", {scenario: button.dataset.scenario});
      const verify = {VALID: "Valid", INVALID: "Tidak valid", NOT_REACHED: "Belum diperiksa"};
      output.replaceChildren(
        element("strong", (report.passed ? "PASS" : "FAIL") + " · " + button.textContent, report.passed ? "passed" : "failed"),
        element("p", "Target: " + report.expected + " · Aktual: " + report.actual),
        element("p", report.reason + " · ECDSA: " + verify[report.verification]),
        element("p", "Ballot sah dalam sesi lab: " + report.before + " → " + report.after),
      );
      notice("Pemeriksaan Security Lab selesai.");
    }, "Menjalankan Security Lab…", (error) => { output.textContent = error.message; });
  });
});
action(async () => {
  render(await request("election"));
  notice("Status pemilihan siap.");
}, "Memuat status pemilihan…");
