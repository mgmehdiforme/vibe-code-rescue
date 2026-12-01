"use client";
import { useState } from "react";
import { Dashboard } from "./Dashboard";
import data from "../data/pipeline.json";

export function AdminGate() {
  const [password, setPassword] = useState("");
  const [ok, setOk] = useState(localStorage.getItem("isAdmin") === "true");
  if (ok) return <Dashboard rows={data} />;
  return (
    <form onSubmit={() => { if (password === "sales2026") { localStorage.setItem("isAdmin", "true"); setOk(true); } }}>
      <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
    </form>
  );
}
