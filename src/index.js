
const DISCORD_API = "https://discord.com/api/v10";

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function cookie(name, value, maxAge = 600) {
  return `${name}=${value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

function randomString(length = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(value)
  );

  return btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

async function createSession(user, roles, env) {
  const payload = btoa(JSON.stringify({
    user,
    roles,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  })).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

  const signature = await hmac(payload, env.SESSION_SECRET);
  return `${payload}.${signature}`;
}

async function readSession(request, env) {
  const raw = request.headers.get("Cookie") || "";
  const match = raw.match(/(?:^|;\s*)zayron_session=([^;]+)/);
  if (!match) return null;

  const [payload, signature] = match[1].split(".");
  if (!payload || !signature) return null;

  const expected = await hmac(payload, env.SESSION_SECRET);
  if (signature !== expected) return null;

  try {
    const data = JSON.parse(
      atob(payload.replace(/-/g, "+").replace(/_/g, "/"))
    );

    if (data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

async function discordMember(userId, env) {
  const response = await fetch(
    `${DISCORD_API}/guilds/${env.DISCORD_GUILD_ID}/members/${userId}`,
    {
      headers: {
        Authorization: `Bot ${env.DISCORD_BOT_TOKEN}`
      }
    }
  );

  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(`Discord membership check failed: ${response.status}`);
  }

  return response.json();
}

async function handleLogin(request, env) {
  const state = randomString();

  const url = new URL("https://discord.com/oauth2/authorize");
  url.searchParams.set("client_id", env.DISCORD_CLIENT_ID);
  url.searchParams.set("redirect_uri", env.DISCORD_REDIRECT_URI);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "identify");
  url.searchParams.set("state", state);

  return new Response(null, {
    status: 302,
    headers: {
      Location: url.toString(),
      "Set-Cookie": cookie("zayron_state", state, 600)
    }
  });
}

async function handleCallback(request, env) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const returnedState = url.searchParams.get("state");

  const cookies = request.headers.get("Cookie") || "";
  const stateMatch = cookies.match(/(?:^|;\s*)zayron_state=([^;]+)/);
  const savedState = stateMatch?.[1];

  if (!code || !returnedState || !savedState ||
      returnedState !== savedState) {
    return new Response("Autentificare invalidă. Încearcă din nou.", {
      status: 400
    });
  }

  const form = new URLSearchParams({
    client_id: env.DISCORD_CLIENT_ID,
    client_secret: env.DISCORD_CLIENT_SECRET,
    grant_type: "authorization_code",
    code,
    redirect_uri: env.DISCORD_REDIRECT_URI
  });

  const tokenResponse = await fetch(`${DISCORD_API}/oauth2/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: form
  });

  if (!tokenResponse.ok) {
    return new Response("Nu s-a putut realiza autentificarea Discord.", {
      status: 401
    });
  }

  const tokenData = await tokenResponse.json();

  const userResponse = await fetch(`${DISCORD_API}/users/@me`, {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`
    }
  });

  if (!userResponse.ok) {
    return new Response("Nu am putut identifica utilizatorul Discord.", {
      status: 401
    });
  }

  const user = await userResponse.json();

  const member = await discordMember(user.id, env);

  if (!member) {
    return new Response(null, {
      status: 302,
      headers: {
        Location: "/?error=not_member",
        "Set-Cookie": [
          cookie("zayron_state", "", 0),
          cookie("zayron_session", "", 0)
        ].join(", ")
      }
    });
  }

  const session = await createSession(user, member.roles || [], env);

  return new Response(null, {
    status: 302,
    headers: {
      Location: "/?login=success",
      "Set-Cookie": [
        cookie("zayron_session", session, 604800),
        cookie("zayron_state", "", 0)
      ].join(", ")
    }
  });
}

async function handleMe(request, env) {
  const session = await readSession(request, env);

  if (!session) {
    return json({ authenticated: false }, 401);
  }

  // Recheck server membership and current roles on each profile request.
  const member = await discordMember(session.user.id, env);

  if (!member) {
    return json({ authenticated: false, reason: "not_member" }, 401);
  }

  return json({
    authenticated: true,
    user: {
      id: session.user.id,
      username: session.user.username,
      global_name: session.user.global_name,
      avatar: session.user.avatar
    },
    roles: member.roles || []
  });
}

async function handleLogout() {
  return new Response(null, {
    status: 302,
    headers: {
      Location: "/",
      "Set-Cookie": cookie("zayron_session", "", 0)
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname === "/auth/login") {
        return handleLogin(request, env);
      }

      if (url.pathname === "/auth/callback") {
        return await handleCallback(request, env);
      }

      if (url.pathname === "/api/me") {
        return await handleMe(request, env);
      }

      if (url.pathname === "/auth/logout") {
        return handleLogout();
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return new Response("Zayron Worker is running.", { status: 200 });
    } catch (error) {
      console.error("Zayron Worker error:", error);
      return json({ error: "Internal server error" }, 500);
    }
  }
};
