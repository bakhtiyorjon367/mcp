// pm2 process file for the lab. ONE process only: sessions live in memory.
module.exports = {
  apps: [
    {
      name: "mcp-auth-lab",
      cwd: "/home/ubuntu/apps/mcp-auth-lab",
      script: "/home/ubuntu/apps/mcp-auth-lab/.venv/bin/uvicorn",
      args: "app.main:app --host 127.0.0.1 --port 3020 --no-server-header",
      interpreter: "none",
      instances: 1,
      autorestart: true,
      max_memory_restart: "600M",
    },
  ],
};
