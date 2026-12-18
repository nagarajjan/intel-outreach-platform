"use client";

import React, { useState } from "react";
import { Button, Input, Textarea } from "./ui/primitives";

interface SchemaProp {
  type?: string;
  title?: string;
  properties?: Record<string, SchemaProp>;
}

export function DynamicRecordForm({
  schema,
  onSubmit,
  submitLabel = "Ingest & Extract Record",
}: {
  schema: { properties?: Record<string, SchemaProp> };
  onSubmit: (record: Record<string, unknown>) => Promise<void>;
  submitLabel?: string;
}) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  const props = schema?.properties || {};

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const payload: Record<string, unknown> = {};
      for (const [key, def] of Object.entries(props)) {
        if (key === "contact_details" && def.properties) {
          const cd: Record<string, string> = {};
          for (const subKey of Object.keys(def.properties)) {
            const v = values[`contact_details.${subKey}`];
            if (v) cd[subKey] = v;
          }
          payload.contact_details = cd;
        } else if (def.type === "array") {
          payload[key] = (values[key] || "")
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
        } else if (def.type === "number" || def.type === "integer") {
          payload[key] = Number(values[key] || 0);
        } else {
          payload[key] = values[key] || "";
        }
      }
      await onSubmit(payload);
      setValues({});
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={handleSubmit} className="grid grid-cols-1 gap-3 md:grid-cols-2">
      {Object.entries(props).map(([key, def]) => {
        if (key === "contact_details" && def.properties) {
          return Object.entries(def.properties).map(([subKey, subDef]) => {
            const fieldKey = `contact_details.${subKey}`;
            return (
              <div key={fieldKey}>
                <label className="mb-1 block text-xs font-medium text-slate-600">
                  Contact {subDef.title || subKey} (PII Vault)
                </label>
                <Input
                  value={values[fieldKey] || ""}
                  onChange={(e) => setValues((p) => ({ ...p, [fieldKey]: e.target.value }))}
                  placeholder={`Enter ${subKey}`}
                />
              </div>
            );
          });
        }
        const isLong = key.includes("description") || key.includes("details") || key.includes("requirements");
        return (
          <div key={key} className={isLong ? "md:col-span-2" : ""}>
            <label className="mb-1 block text-xs font-medium text-slate-600">
              {def.title || key} {def.type === "array" ? "(comma-separated)" : ""}
            </label>
            {isLong ? (
              <Textarea
                rows={2}
                required
                value={values[key] || ""}
                onChange={(e) => setValues((p) => ({ ...p, [key]: e.target.value }))}
              />
            ) : (
              <Input
                type={def.type === "number" ? "number" : "text"}
                required
                value={values[key] || ""}
                onChange={(e) => setValues((p) => ({ ...p, [key]: e.target.value }))}
              />
            )}
          </div>
        );
      })}
      <div className="md:col-span-2 flex justify-end pt-2">
        <Button type="submit" disabled={busy}>
          {busy ? "Processing..." : submitLabel}
        </Button>
      </div>
    </form>
  );
}
