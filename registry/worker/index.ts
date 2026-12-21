import { handleGatewayRequest, type GatewayEnv } from "./gateway";
import { runScheduledHttpDiagnostics } from "./diagnostics";
import { runChannelAgentsSweep } from "./video-control";

// Durable Object classes must be exported from the main module.
export { MeshChannelDO } from "./mesh-snapshots";
export { RepoRefsDO } from "./git-http";

export default {
  async fetch(request: Request, env: GatewayEnv): Promise<Response> {
    return handleGatewayRequest(request, env);
  },
  async scheduled(
    _controller: { scheduledTime: number; cron: string },
    env: GatewayEnv,
    ctx: { waitUntil(promise: Promise<unknown>): void },
  ): Promise<void> {
    ctx.waitUntil(
      Promise.allSettled([
        runScheduledHttpDiagnostics(env),
        runChannelAgentsSweep({ env, channel: "metal", actorEmail: "cron@dialtone.earth" }),
      ]),
    );
  },
};
