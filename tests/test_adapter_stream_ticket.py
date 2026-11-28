# Renovacion del ticket del stream (carril fix/stream-ticket-renewal).
#
# Por que: el ticket HMAC del stream vence a la hora. El socket abierto no caduca,
# pero al RECONECTAR el worker responde HTTP 401 en el handshake. Antes el conector
# reintentaba con el mismo ticket para siempre. Ahora renueva leyendo `exp` en local
# (cero lecturas de sesion en el caso normal) y nunca martillea `GET /session`:
#   - un 401 con token vencido o recien emitido renueva UNA vez por token;
#   - un 5xx/429/520/1101 no lee sesion desde el stream;
#   - una escalera de cooldown (5 -> 15 -> 60 min) acota los intentos;
#   - el cooldown se resetea solo cuando el handshake conecta.
import asyncio
import base64
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parents[1]
if str(PLUGIN_DIR.parent) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR.parent))

import bunny_space.adapter as adapter_module  # noqa: E402
from bunny_space.adapter import BunnySpaceAdapter  # noqa: E402

import websockets  # noqa: E402
from websockets.datastructures import Headers  # noqa: E402
from websockets.exceptions import InvalidStatus  # noqa: E402
from websockets.http11 import Response  # noqa: E402

_REAL_SLEEP = asyncio.sleep


def make_token(exp: int, bot: str = "bot-1") -> str:
    """Ticket con la forma de bot-stream-token.ts: base64url("botId|exp").base64url(hmac)."""
    body = base64.urlsafe_b64encode(f"{bot}|{exp}".encode("utf-8")).decode("ascii").rstrip("=")
    return f"{body}.{'s' * 43}"


def _token_exp(token):
    fn = getattr(adapter_module, "_stream_token_exp", None)
    if fn is None:
        raise AssertionError("falta _stream_token_exp en adapter.py")
    return fn(token)


class StreamTokenExpTests(unittest.TestCase):
    def test_lee_el_exp_del_ticket(self):
        self.assertEqual(_token_exp(make_token(1_700_003_600)), 1_700_003_600)

    def test_tolera_cualquier_longitud_de_padding(self):
        # botId de longitud distinta cambia el padding de base64.
        for bot in ("a", "ab", "abc", "abcd", "bot-largo-de-prueba"):
            with self.subTest(bot=bot):
                self.assertEqual(_token_exp(make_token(1_700_000_123, bot)), 1_700_000_123)

    def test_malformado_devuelve_none(self):
        self.assertIsNone(_token_exp(""))
        self.assertIsNone(_token_exp("sin-punto"))
        self.assertIsNone(_token_exp(None))
        self.assertIsNone(_token_exp("%%%.firma"))
        # payload sin separador "|" ni exp numerico
        body = base64.urlsafe_b64encode(b"solo-bot").decode("ascii").rstrip("=")
        self.assertIsNone(_token_exp(f"{body}.firma"))
        body = base64.urlsafe_b64encode(b"bot|no-es-numero").decode("ascii").rstrip("=")
        self.assertIsNone(_token_exp(f"{body}.firma"))


class StreamTicketLoopTests(unittest.IsolatedAsyncioTestCase):
    """Bucle `_stream_loop` con reloj falso, sleep falso y websockets.connect falso."""

    def setUp(self):
        self.clock = 1_700_000_000.0
        self.start = self.clock
        self.sleeps = []
        self.load_calls = []  # instante de cada lectura de /session
        self.connect_urls = []
        self.outcomes = []  # por conexion: entero (HTTP) | "ok" | Exception
        self.stop_after = 1
        self.on_load = None  # callable(adapter, k) ejecutado en cada lectura
        self.stop_clock = None
        self.sleep_advance = None  # si se fija, cada sleep avanza este valor (reloj)
        self.outcome_fn = None  # callable(adapter, index) -> resultado de la conexion

        patches = [
            mock.patch.object(adapter_module.time, "time", lambda: self.clock),
            mock.patch.object(adapter_module.asyncio, "sleep", self._fake_sleep),
            mock.patch.object(websockets, "connect", self._fake_connect),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    async def _fake_sleep(self, seconds, *args, **kwargs):
        self.sleeps.append(float(seconds))
        self.clock += float(seconds if self.sleep_advance is None else self.sleep_advance)
        await _REAL_SLEEP(0)

    def _fake_connect(self, url, **kwargs):
        index = len(self.connect_urls)
        self.connect_urls.append(url)
        if self.outcome_fn is not None:
            outcome = self.outcome_fn(self.adapter, index)
        else:
            outcome = self.outcomes[min(index, len(self.outcomes) - 1)] if self.outcomes else "ok"
        if index + 1 >= self.stop_after or (
            self.stop_clock is not None and self.clock - self.start >= self.stop_clock
        ):
            self.adapter._running = False
        return _FakeConnect(outcome)

    async def _fake_load(self):
        self.load_calls.append(self.clock)
        k = len(self.load_calls)
        if self.on_load is not None:
            self.on_load(self.adapter, k)
        self.adapter._last_session_loaded_at = self.clock

    def build(self, token):
        self.adapter = object.__new__(BunnySpaceAdapter)
        self.adapter._running = True
        self.adapter.stream_url = "https://stream.example.test/ws"
        self.adapter.stream_token = token
        self.adapter._wake = asyncio.Event()
        self.adapter._load_session = self._fake_load
        return self.adapter

    async def run_loop(self):
        await self.adapter._stream_loop()

    def expired(self):
        return make_token(int(self.clock) - 100)

    def valid(self):
        return make_token(int(self.clock) + 3600)

    # (a) token vencido, connect -> 401, la sesion falla. Vara: como mucho una lectura
    # por ventana de cooldown (300 s). Con las vueltas de esta prueba (sleep 5..60 s)
    # el reloj simulado avanza menos de 300 s, asi que hay exactamente una lectura.
    async def test_a_relay_caido_con_token_vencido_no_martillea_session(self):
        for mode in ("keep", "raise"):
            with self.subTest(mode=mode):
                self._reset()
                token = self.expired()
                self.outcomes = [401]
                self.stop_after = 10_000
                self.stop_clock = 250  # la ultima vuelta antes de 300 s; ver el comentario

                def failing_load(adapter, k, mode=mode):
                    if mode == "raise":
                        raise ConnectionError("relay 500")
                    # "keep": la sesion no entrega token nuevo

                self.on_load = failing_load
                self.build(token)
                await self.run_loop()
                self.assertEqual(len(self.load_calls), 1)
                self.assertGreaterEqual(len(self.connect_urls), 6)

    # Replica del 31-oct: el DNS sigue caido en la primera lectura de sesion (el token
    # no cambia), la segunda ya entrega un ticket vigente. El stream DEBE volver a
    # leer tras la ventana de cooldown: nada de guardas que lo dejen sordo.
    async def test_j_replica_31_oct_segunda_lectura_recupera_el_stream(self):
        old = self.expired()
        issued = {}

        def load(adapter, k):
            if k == 2:
                issued["new"] = make_token(int(self.clock) + 3600, "bot-2")
                adapter.stream_token = issued["new"]

        self.on_load = load
        self.outcome_fn = lambda adapter, index: "ok" if adapter.stream_token != old else 401
        self.stop_after = 40
        self.build(old)
        await self.run_loop()
        self.assertEqual(len(self.load_calls), 2)
        self.assertGreaterEqual(self.load_calls[1] - self.load_calls[0], 300)
        self.assertIn(old, self.connect_urls[0])
        self.assertIn(issued["new"], self.connect_urls[-1])

    # Replica del 26-oct: la sesion falla 23 h simuladas (una vuelta = 60 s). El techo
    # de lecturas es 2 + horas (escalera 5 -> 15 -> 60 min) y la escalera se aplica de
    # verdad: separaciones >= 300, >= 900 y >= 3600 s.
    async def test_k_techo_23h_con_sesion_caida(self):
        self._reset()
        self.sleep_advance = 60.0
        self.outcomes = [401]
        self.stop_after = 10**9
        self.stop_clock = 23 * 3600
        self.build(self.expired())
        await self.run_loop()
        self.assertLessEqual(len(self.load_calls), 2 + 23)
        self.assertGreaterEqual(len(self.load_calls), 4)
        gaps = [b - a for a, b in zip(self.load_calls, self.load_calls[1:])]
        self.assertTrue(all(g >= 300 for g in gaps), gaps)
        self.assertGreaterEqual(gaps[1], 900)
        self.assertGreaterEqual(gaps[2], 3600)

    # (b) token vencido, connect -> 401, la sesion entrega uno nuevo: se usa.
    async def test_b_401_con_token_vencido_usa_el_token_nuevo(self):
        fresh = make_token(int(self.clock) + 3600, "bot-1")
        self.outcomes = [401, "ok"]
        self.stop_after = 2
        self.on_load = lambda adapter, k: setattr(adapter, "stream_token", fresh)
        self.build(self.expired())
        await self.run_loop()
        self.assertEqual(len(self.load_calls), 1)
        self.assertIn(fresh, self.connect_urls[-1])

    async def test_b2_401_con_token_vigente_renueva_una_vez_y_usa_el_nuevo(self):
        fresh = make_token(int(self.clock) + 3600, "bot-1")
        self.outcomes = [401, "ok"]
        self.stop_after = 2
        self.on_load = lambda adapter, k: setattr(adapter, "stream_token", fresh)
        self.build(self.valid())
        await self.run_loop()
        self.assertEqual(len(self.load_calls), 1)
        self.assertIn(fresh, self.connect_urls[-1])

    # (c) 5xx / 429 / 520 / 1101 / otro: cero lecturas de sesion desde el stream.
    async def test_c_errores_del_relay_no_leen_sesion(self):
        for code in (500, 503, 429, 520, 1101):
            with self.subTest(code=code):
                self._reset()
                self.outcomes = [code]
                self.stop_after = 8
                self.build(self.valid())
                await self.run_loop()
                self.assertEqual(self.load_calls, [])
                self.assertEqual(len(self.connect_urls), 8)

    # (d) token vigente: cero lecturas antes de conectar.
    async def test_d_token_vigente_no_lee_antes_de_conectar(self):
        self.outcomes = ["ok"]
        self.stop_after = 1
        self.build(self.valid())
        await self.run_loop()
        self.assertEqual(self.load_calls, [])
        self.assertEqual(len(self.connect_urls), 1)

    # (e) 401 persistente con token nuevo: una sola lectura y backoff 5->60.
    async def test_e_401_persistente_una_lectura_y_backoff_escala(self):
        self.outcomes = [401]
        self.stop_after = 6
        self.on_load = lambda adapter, k: setattr(
            adapter, "stream_token", make_token(int(self.clock) + 3600, f"bot-{k}")
        )
        self.build(self.valid())
        await self.run_loop()
        self.assertEqual(len(self.load_calls), 1)
        self.assertEqual(self.sleeps, [5.0, 10.0, 20.0, 40.0, 60.0])

    # (f) higiene: el log lleva el codigo HTTP real.
    async def test_f_el_log_incluye_el_codigo_http(self):
        self.outcomes = [401, 503, ConnectionError("x")]
        self.stop_after = 3
        self.build(self.valid())
        with self.assertLogs(adapter_module.logger, level="INFO") as logs:
            await self.run_loop()
        text = "\n".join(logs.output)
        self.assertIn("stream disconnected (InvalidStatus 401); retrying in 5s", text)
        self.assertIn("stream disconnected (InvalidStatus 503); retrying in 10s", text)
        self.assertIn("stream disconnected (ConnectionError); retrying in 20s", text)

    # Cooldown: 5 -> 15 -> 60 min entre renovaciones desde el stream (tokens distintos).
    async def test_g_escalera_de_cooldown_entre_renovaciones(self):
        self.outcomes = [401]
        self.stop_clock = 4000
        self.stop_after = 10_000
        self.on_load = lambda adapter, k: setattr(
            adapter, "stream_token", make_token(int(self.clock) - 100 + k, f"bot-{k}")
        )
        self.build(self.expired())
        await self.run_loop()
        self.assertEqual(len(self.load_calls), 3)
        self.assertGreaterEqual(self.load_calls[1] - self.load_calls[0], 300)
        self.assertGreaterEqual(self.load_calls[2] - self.load_calls[1], 900)

    # Sesion recien leida por el poll: el stream se salta la lectura (margen 30 s).
    async def test_h_sesion_fresca_se_salta_la_lectura(self):
        self.outcomes = [401]
        self.stop_after = 1
        self.build(self.expired())
        self.adapter._last_session_loaded_at = self.clock - 5
        await self.run_loop()
        self.assertEqual(self.load_calls, [])

    # Conectar resetea la escalera y el cooldown.
    async def test_i_conectar_resetea_el_cooldown(self):
        self.outcomes = ["ok"]
        self.stop_after = 1
        self.build(self.valid())
        self.adapter._stream_refresh_level = 2
        self.adapter._stream_refresh_cooldown_until = self.clock + 3600
        await self.run_loop()
        self.assertEqual(self.adapter._stream_refresh_level, 0)
        self.assertEqual(self.adapter._stream_refresh_cooldown_until, 0.0)

    def _reset(self):
        self.load_calls = []
        self.connect_urls = []
        self.sleeps = []
        self.stop_clock = None
        self.sleep_advance = None
        self.outcome_fn = None
        self.clock = self.start


class _FakeConnect:
    """Imita `websockets.connect(...)` como gestor asincrono."""

    def __init__(self, outcome):
        self.outcome = outcome

    async def __aenter__(self):
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        if isinstance(self.outcome, int):
            raise InvalidStatus(Response(self.outcome, "Rejected", Headers(), b""))
        return _FakeWS()

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _FakeWS:
    async def send(self, message):
        return None

    def __aiter__(self):
        return self

    async def __anext__(self):
        raise StopAsyncIteration


if __name__ == "__main__":
    unittest.main()
