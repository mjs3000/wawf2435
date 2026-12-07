import json
import os
import socketserver

from eth_typing import BLSPrivateKey, BLSPubkey, BLSSignature
from secrets import randbelow
from typing import Dict, Generator, List

from Crypto.PublicKey import ECC

from py_ecc.bls.ciphersuites import G2ProofOfPossession as bls
from py_ecc.bls.g2_primitives import pubkey_to_G1
from py_ecc.bls.point_compression import decompress_G1
from py_ecc.bls.typing import G1Compressed

from py_ecc.optimized_bls12_381.optimized_curve import add, curve_order, G1, multiply, neg, normalize

FLAG = os.environ.pop('FLAG', None)
if FLAG:
    FLAG = FLAG.strip()
if not FLAG:
    try:
        with open('flag.txt') as f:
            FLAG = f.read().strip()
    except FileNotFoundError:
        FLAG = 'RAIJIN{f4k3_fl4g}'

RJ_HOST    = os.environ.get('RJ_HOST', '0.0.0.0')
RJ_PORT    = int(os.environ.get('RJ_PORT', '9812'))
RJ_TIMEOUT = float(os.environ.get('RJ_TIMEOUT', '600'))


def storm() -> Generator[int, None, None]:
    charge = randbelow(curve_order)
    Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
    Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
    G = ECC.EccPoint(Gx, Gy, curve='p256')
    beast = ECC.generate(curve='p256').pointQ
    W0 = G * charge + beast
    Wn = W0

    while True:
        Wn += G
        yield Wn.x >> 32
        yield Wn.y >> 32

class StormLink:
    def __init__(self, sock):
        self._rfile = sock.makefile('rb')
        self._wfile = sock.makefile('wb')

    def input(self, prompt: str = '') -> str:
        self._wfile.write(prompt.encode())
        self._wfile.flush()
        line = self._rfile.readline()
        if not line:
            raise EOFError('storm-caller vanished')
        return line.decode(errors='replace').strip()

    def print(self, text: str = '') -> None:
        self._wfile.write((text + '\n').encode())
        self._wfile.flush()

    def close(self) -> None:
        for f in (self._wfile, self._rfile):
            try:
                f.close()
            except OSError:
                pass

class Raiju:
    def __init__(self, unit_id: int, attested: bool = True):
        self.unit_id: int            = unit_id
        self.attested: bool          = attested
        self.pk:       BLSPubkey     = BLSPubkey(b'')
        self._sk:      BLSPrivateKey = BLSPrivateKey(0)

        if self.attested:
            self._sk = BLSPrivateKey(randbelow(curve_order))
            self.pk = bls.SkToPk(self._sk)

    def describe(self) -> Dict[str, str]:
        return {'unit_id': hex(self.unit_id)[2:], 'pk': self.pk.hex()}


class RaijinCore:
    def __init__(self, n: int):
        self.storm:   Generator[int, None, None] = storm()
        self.raijus:  List[Raiju]                = []

        for _ in range(n):
            self.summon()

    def _find_raiju(self, unit_id: int) -> Raiju | None:
        for r in self.raijus:
            if r.unit_id == unit_id:
                return r

    def summon(self) -> Dict[str, str]:
        r = Raiju(next(self.storm))
        self.raijus.append(r)
        return {'msg': 'Do not lose your secret charge!', 'sk': hex(r._sk)[2:], **r.describe()}

    def enlist(self, pk: BLSPubkey) -> Dict[str, str]:
        if not pk:
            return {'error': 'This command requires a public key'}

        r = Raiju(next(self.storm), attested=False)
        r.pk = pk
        self.raijus.append(r)
        return {'msg': 'Raiju enlisted but not attested', 'unit_id': hex(r.unit_id)[2:]}

    def attest(self, unit_id: int, io: StormLink) -> Dict[str, str]:
        r = self._find_raiju(unit_id)

        if not r:
            return {'error': 'No Raiju found'}

        if r.attested:
            return {'error': 'Raiju already attested'}

        io.print(json.dumps({'msg': 'Prove that you hold the secret charge bound to your sigil: pk = sk * G1'}))

        Pk = pubkey_to_G1(r.pk)

        for _ in range(64):
            C_hex = io.input('Offer a random bolt x and send me C = x * G1 (hex): ')
            C = decompress_G1(G1Compressed(int(C_hex, 16)))

            if next(self.storm) & 1:
                x = int(io.input('Reveal x (hex): '), 16)

                if normalize(multiply(G1, x)) != normalize(C):
                    return {'error': 'Attestation failed!'}
            else:
                sk_x = int(io.input('Reveal (sk + x) (hex): '), 16)

                if normalize(add(multiply(G1, sk_x), neg(Pk))) != normalize(C):
                    return {'error': 'Attestation failed!'}

        r.attested = True
        return {'msg': 'Raiju attested'}

    def muster(self, unit_id: int, sig: BLSSignature) -> Dict[str, str] | List[Dict[str, str]]:
        if not sig:
            return {'error': 'This command requires a thunder-mark'}

        r = self._find_raiju(unit_id)

        if not r:
            return {'error': 'No Raiju found'}

        if not bls.Verify(r.pk, b'muster', sig):
            return {'error': 'Invalid thunder-mark'}

        return [r.describe() for r in self.raijus]

    def break_seal(self, agg_sig: BLSSignature) -> Dict[str, str]:
        agg_pk = [r.pk for r in self.raijus if r.attested]

        if not agg_sig:
            return {'error': 'This command requires an aggregated thunder-mark'}
        elif bls.FastAggregateVerify(agg_pk, b'break_seal', agg_sig):
            return {'msg': 'The seal is broken! The storm reveals its secrets!', 'flag': FLAG}
        else:
            return {'error': 'Invalid aggregated thunder-mark'}

    def help(self) -> Dict[str, str]:
        return {
            'help':       'Show this panel',
            'summon':     'Call forth a new Raiju, already attested',
            'enlist':     'Bind an outside Raiju to the Grid, given a public key',
            'attest':     'Start the interactive ritual to attest a Raiju given a unit_id',
            'muster':     'Return the roster of all registered Raiju',
            'break_seal': 'Break the seal and reveal the secrets, given an aggregated thunder-mark of all attested Raiju',
            'blackout':   'Shut down the RAIJIN Orbital Grid',
        }

    def execute(self, data: Dict[str, str], io: StormLink) -> Dict[str, str] | List[Dict[str, str]]:
        cmd     = data.get('cmd')
        pk      = BLSPubkey(bytes.fromhex(data.get('pk', '')))
        sig     = BLSSignature(bytes.fromhex(data.get('sig', '')))
        unit_id = int(data.get('unit_id', '0'), 16)

        if cmd == 'summon':
            return self.summon()
        elif cmd == 'enlist':
            return self.enlist(pk)
        elif cmd == 'attest':
            return self.attest(unit_id, io)
        elif cmd == 'muster':
            return self.muster(unit_id, sig)
        elif cmd == 'break_seal':
            return self.break_seal(sig)
        elif cmd == 'blackout':
            return {'error': 'blackout'}

        return self.help()


def session(io: StormLink) -> None:
    io.print('Welcome, storm-caller! You have been invited to command the RAIJIN Orbital Grid, the thunder-hearted core that keeps this orbital habitat alive. It is very powerful and totally secure. Only attested Raiju units may wield it, so you need to summon a Raiju of your own to interact with the Grid, or maybe enlist an outside one. The key to our success is that critical orders need the thunder-marks of all registered Raiju. Not even the Oni can out-thunder our security!\n')

    cohort = {
        'Raiju Vanguard Units',
        'Thunder Drum Batteries',
        'Oni Infiltrators',
        'Storm Herald Drones',
        'Static Scavenger Swarms',
    }

    core = RaijinCore(len(cohort - {'Oni Infiltrators'}))
    io.print(json.dumps(core.help(), indent=2))
    io.print('')

    while True:
        try:
            line = io.input('> ')
        except EOFError:
            return

        try:
            res = core.execute(json.loads(line), io)
        except (json.JSONDecodeError, ValueError):
            res = {'error': 'The Grid rejects this malformed order'}

        io.print(json.dumps(res))
        io.print('')

        if isinstance(res, dict) and 'error' in res:
            return


class RaijuHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(RJ_TIMEOUT)
        io = StormLink(self.request)
        try:
            session(io)
        except (EOFError, OSError, ValueError):
            pass  # caller vanished or the storm timed out
        finally:
            io.close()


class GridServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    with GridServer((RJ_HOST, RJ_PORT), RaijuHandler) as srv:
        print(f'[raijin-grid] the RAIJIN Orbital Grid listens on {RJ_HOST}:{RJ_PORT}', flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main(
