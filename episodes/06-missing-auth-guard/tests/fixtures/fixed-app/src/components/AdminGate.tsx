"use client";
import { useEffect, useState } from "react";
import { Dashboard } from "./Dashboard";

export function AdminGate() {
  const [rows, setRows] = useState(null);
  useEffect(() => { fetch("/api/pipeline").then((r) => (r.ok ? r.json() : null)).then(setRows); }, []);
  if (!rows) return <a href="/login">Sign in to see the pipeline</a>;
  return <Dashboard rows={rows} />;
}
