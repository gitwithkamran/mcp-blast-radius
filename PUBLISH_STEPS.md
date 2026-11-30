# Publish MCP Blast Radius (Relate hackathon, deadline 11 Dec 6 pm PST = 12 Dec 03:00 Spain)
Everything is built and tested (54 tests pass, secret scan clean, VQI PASS on the demo video).
These steps need Kamran (public publishing + accepting the hackathon rules).

1. Create the public repo and push (run in this folder):
   gh repo create gitwithkamran/mcp-blast-radius --public --source . --remote origin --push
2. Add the required topics:
   gh repo edit gitwithkamran/mcp-blast-radius --add-topic relate --add-topic relate-neo4j-hackathon --add-topic mcp --add-topic neo4j
3. Register at https://relate.devpost.com (Join hackathon) and start a project; paste the text from DEVPOST_DRAFT.md.
   Video: https://youtu.be/tOqOxPfHRMQ (unlisted on Explained by Kamran; make public later if you want).
4. Tick the rules box and Submit.
