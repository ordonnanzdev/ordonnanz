import fixture from "./bridge-contract.json";
import type {
  BridgeError,
  RecoveryBundle,
  RouteResolveResponse,
  StatusResponse,
} from "./types";

// Type-level drift guard: `npm run typecheck` fails if the committed fixture no longer
// matches the Rust DTO shape. The Rust bridge test also deserializes this same fixture.
const status: StatusResponse = fixture.status;
const up: StatusResponse = fixture.up;
const error: BridgeError = fixture.error;
const route: RouteResolveResponse = fixture.route;
const recovery: RecoveryBundle = fixture.recovery;

export const BRIDGE_CONTRACT = { status, up, error, route, recovery } as const;
