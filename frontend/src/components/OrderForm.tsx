import "./OrderForm.css";
import { useEffect, useState } from "react";
import prices from "../../../backend/prices.json";
import { api } from "../api/client";
import type { OrderReceipt, OrderRequest } from "../types";

export type Choice = Pick<OrderRequest, "buyer" | "period">;

const FIELDS = [
  ["organisation", "Organisation name", "organization"], ["name", "Contact name", "name"], ["email", "Email", "email"],
  ["phone", "Phone (optional)", "tel"], ["address", "Billing address", "street-address"], ["country", "Country", "country-name"],
] as const;

/** Who is buying and what. No card or bank details are asked for: the seller sends an invoice. */
export default function OrderForm({ choice, onClose, onSent }: { choice: Choice; onClose?: () => void; onSent?: () => void }) {
  const [order, setOrder] = useState<OrderRequest>({ ...choice, product: "browser", organisation: "", name: "", email: "", phone: "", address: "", country: "" });
  const [receipt, setReceipt] = useState<OrderReceipt | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const plan = prices.plans[order.buyer];
  // A price button changes the choice without losing what has been typed.
  useEffect(() => { setOrder((o) => ({ ...o, buyer: choice.buyer, period: choice.period })); setReceipt(null); }, [choice]);
  const set = (name: keyof OrderRequest, value: string) => setOrder((o) => ({ ...o, [name]: value }));

  const send = (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    api.order(order).then((r) => { setReceipt(r); onSent?.(); }).catch((x) => setError(x.message)).finally(() => setBusy(false));
  };

  if (receipt) return (
    <div className="order-form" role="status">
      <strong>Order {receipt.id} received.</strong>
      <p>An invoice for {receipt.currency} ${receipt.amount.toLocaleString("en-CA")} ({receipt.period}) will be sent to {receipt.email}.
        When it is paid, {receipt.seats === 1 ? "your key file is" : `your ${receipt.seats} key files are`} sent to the same address.
        {receipt.product === "desktop" ? " Get the program from the Desktop app icon at the top of the page." : ""}</p>
      {onClose && <button type="button" onClick={onClose}>Close</button>}
    </div>
  );

  return (
    <form className="order-form" onSubmit={send}>
      <strong>Order form: {plan.label}, {order.period}, {prices.currency} ${plan[order.period].toLocaleString("en-CA")}</strong>
      <label>Who is buying?
        <select value={order.buyer} onChange={(e) => set("buyer", e.target.value)}>
          <option value="individual">Individual (1 licence)</option>
          <option value="organisation">Organisation ({prices.plans.organisation.seats} licences)</option>
        </select>
      </label>
      <label>How often do you pay?
        <select value={order.period} onChange={(e) => set("period", e.target.value)}>
          <option value="monthly">Monthly</option>
          <option value="yearly">Yearly</option>
        </select>
      </label>
      {FIELDS.filter(([id]) => id !== "organisation" || order.buyer === "organisation").map(([id, label, auto]) => (
        <label key={id}>{label}
          <input type={id === "email" ? "email" : "text"} autoComplete={auto} required={id !== "phone"} value={order[id]} onChange={(e) => set(id, e.target.value)} />
        </label>
      ))}
      <label>How will you use it?
        <select value={order.product} onChange={(e) => set("product", e.target.value)}>
          <option value="browser">In the browser</option>
          <option value="desktop">Windows desktop app (download)</option>
        </select>
      </label>
      <p className="muted">Payment is by invoice. Do not enter card or bank details here. What you type is kept by the seller to send the invoice and the licence.</p>
      {error && <p className="error">{error}</p>}
      <div className="order-buttons">
        <button className="primary" disabled={busy}>{busy ? "Sending…" : "Send order"}</button>
        {onClose && <button type="button" onClick={onClose}>Cancel</button>}
      </div>
    </form>
  );
}
