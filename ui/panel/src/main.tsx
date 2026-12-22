import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "../../tokens/dist/tokens.css";
import "./styles.css";
import { App } from "./App";

const container = document.getElementById("root");
if (!container) {
  throw new Error("the panel root element is missing");
}

createRoot(container).render(
  <StrictMode>
    <App />
  </StrictMode>,
);