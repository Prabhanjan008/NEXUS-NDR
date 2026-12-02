import { ChartConfig } from "@/components/ui/chart";

export interface User {
  name: string;
  initials: string;
  avatar: string;
}

export const app1User: User = {
  name: "Prabhanjan",
  initials: "PB",
  avatar: "",
};

export const app1ChartConfig: ChartConfig = {
  normal: {
    label: "Normal Flows",
    color: "#22c55e",
  },
  anomalies: {
    label: "Anomalies",
    color: "#38bdf8",
  },
};
