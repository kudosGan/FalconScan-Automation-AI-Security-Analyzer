import "./Orders.css";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import OrderForm from "../components/OrderForm";
import type { Order } from "../types";

/** The key files, saved on this computer to attach to an email by hand. */
function saveKeys(o: Order) {
  o.keys.forEach((key, i) => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([key + "\n"], { type: "text/plain" }));
    a.download = o.keys.length > 1 ? `licence-key-${i + 1}.txt` : "licence-key.txt";
    a.click();
    URL.revokeObjectURL(a.href);
  });
}

const NEW_ORDER = { buyer: "individual", period: "yearly" } as const;

/** Administrator: orders, who has paid, and who is due to renew. */
export default function Orders() {
  const [orders, setOrders] = useState<Order[] | null>(null);
  const [error, setError] = useState("");
  const [adding, setAdding] = useState(false);

  const run = (p: Promise<Order[]>) => p.then((o) => { setOrders(o); setError(""); }).catch((e) => setError(e.message));
  useEffect(() => { run(api.orders()); }, []);

  const paid = (o: Order) => window.confirm(`Has the payment of ${o.currency} $${o.amount} for ${o.id} arrived? New licence keys will be made and emailed to ${o.email} if mail is set up.`) && run(api.orderPaid(o.id));
  const remove = (o: Order) => window.confirm(`Delete order ${o.id}? Keys already sent keep working until their end date.`) && run(api.orderDelete(o.id));

  return (
    <div className="orders">
      <h2>Orders and payments</h2>
      {!adding && <p><button onClick={() => setAdding(true)}>New order</button></p>}
      {adding && <div className="card"><OrderForm choice={NEW_ORDER} onClose={() => setAdding(false)} onSent={() => run(api.orders())} /></div>}
      {error && <p className="error">{error}</p>}
      {orders?.length === 0 && <p className="muted">No orders yet.</p>}
      {orders?.map((o) => (
        <div key={o.id} className="card">
          <div className="order-head">
            <strong>{o.id}</strong> {o.organisation || o.name} · {o.period} · {o.product} · {o.currency} ${o.amount}
            <span className={"order-state " + o.state.split(" ")[0].toLowerCase()}>{o.state}{o.ends ? ` (ends ${o.ends})` : ""}</span>
          </div>
          <div className="muted">{[o.name, o.email, o.phone, o.address, o.country].filter(Boolean).join(" · ")}</div>
          {o.emailed && <div className="muted">Keys emailed on {o.emailed}.</div>}
          {o.paid && !o.emailed && <div className="error">{o.emailError ? `Email not sent: ${o.emailError}` : "Keys not emailed (mail is not set up). Download the key file and attach it yourself."}</div>}
          <div className="order-actions">
            <button onClick={() => paid(o)}>{o.paid ? "Renewal paid" : "Mark paid"}</button>
            {o.paid && <button onClick={() => saveKeys(o)}>Download key file{o.keys.length > 1 ? "s" : ""}</button>}
            <a href={`mailto:${encodeURIComponent(o.email)}?subject=${encodeURIComponent("Falcon Scan order " + o.id)}`}>Email buyer</a>
            <button onClick={() => remove(o)}>Delete</button>
          </div>
        </div>
      ))}
    </div>
  );
}
