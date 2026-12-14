#!/usr/bin/env node
import readline from "node:readline";
import { NotaryMcpServer } from "../src/server.mjs";

const server = new NotaryMcpServer();
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (err) {
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `parse error: ${err.message}` },
      }) + "\n",
    );
    return;
  }

  const resp = await server.handleRequest(req);
  if (resp !== null) {
    process.stdout.write(JSON.stringify(resp) + "\n");
  }
});
