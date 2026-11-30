CREATE RANGE INDEX `server_scan_name` FOR (n:`Server`) ON (n.`scan`, n.`name`);
CREATE CONSTRAINT `agent_uid` FOR (n:`Agent`) REQUIRE (n.`uid`) IS UNIQUE;
CREATE CONSTRAINT `capability_name` FOR (n:`Capability`) REQUIRE (n.`name`) IS UNIQUE;
CREATE CONSTRAINT `resource_key` FOR (n:`Resource`) REQUIRE (n.`key`) IS UNIQUE;
CREATE CONSTRAINT `scan_id` FOR (n:`Scan`) REQUIRE (n.`id`) IS UNIQUE;
CREATE CONSTRAINT `server_uid` FOR (n:`Server`) REQUIRE (n.`uid`) IS UNIQUE;
CREATE CONSTRAINT `tool_uid` FOR (n:`Tool`) REQUIRE (n.`uid`) IS UNIQUE;
