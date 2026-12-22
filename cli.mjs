#!/usr/bin/env node
// prooflight <url> | --project <folder> [scan flags]   scan and print the results (same flags as scan.mjs)
// prooflight serve                                      the local web page
// prooflight mcp                                        a Model Context Protocol server, so AI agents can run scans
// prooflight update-osv [ecosystem ...]                 download the vulnerability database
const SUB = { serve: './server.mjs', mcp: './mcp.mjs', 'update-osv': './scripts/update-osv.mjs' };
const sub = SUB[process.argv[2]];
if (sub) process.argv.splice(2, 1);
await import(sub ?? './scan.mjs');
