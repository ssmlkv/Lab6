"""Учебная модель DSR в сети из семи узлов с обменом по UDP."""

from __future__ import annotations

import json
import socket
import sys
from contextlib import ExitStack
from dataclasses import asdict, dataclass, replace
from itertools import combinations
from typing import Callable, Optional


INITIAL_POSITIONS = {
    1: (1, 0),
    2: (0, 3),
    3: (3, 4),
    4: (4, 1),
    5: (6, 5),
    6: (8, 3),
    7: (9, 5),
}
RADIO_RANGE_SQUARED = 11
STEPS_PER_POSITION = 3
DISCOVERY_TIMEOUT = 2 * len(INITIAL_POSITIONS) + 1
MAX_DISCOVERY_ATTEMPTS = 3
MAX_DATA_RETRIES = 2
SOURCE = 1
DESTINATION = 7
DEMO_MESSAGES = {
    1: (1, "Проверка исходного маршрута"),
    13: (2, "Проверка маршрута после перемещения"),
}
MAX_STEPS = 64


def positions_at(step: int) -> dict[int, tuple[int, int]]:
    positions = INITIAL_POSITIONS.copy()
    epoch = (step - 1) // STEPS_PER_POSITION
    positions[4] = (4, 1 - epoch % 2)
    positions[6] = (8, 3 + epoch % 2)
    if epoch >= 5:
        positions[7] = (10, 5)
    return positions


def radio_links(positions: dict[int, tuple[int, int]]) -> set[tuple[int, int]]:
    links = set()
    for a, b in combinations(sorted(positions), 2):
        ax, ay = positions[a]
        bx, by = positions[b]
        if (ax - bx) ** 2 + (ay - by) ** 2 <= RADIO_RANGE_SQUARED:
            links.add((a, b))
    return links


def route_text(route: tuple[int, ...]) -> str:
    return " → ".join(map(str, route))


@dataclass(frozen=True)
class Packet:
    kind: str
    source_id: int
    destination_id: int
    path: tuple[int, ...] = ()
    hop_count: int = 0
    broadcast_id: Optional[int] = None
    message_id: Optional[int] = None
    text: Optional[str] = None

    @property
    def route(self) -> tuple[int, ...]:
        return (self.source_id, *self.path, self.destination_id)

    def fields(self) -> dict:
        return {key: value for key, value in asdict(self).items() if value is not None}

    def encode(self) -> bytes:
        return json.dumps(self.fields(), ensure_ascii=False).encode("utf-8")

    @classmethod
    def decode(cls, wire: bytes) -> Packet:
        fields = json.loads(wire)
        fields["path"] = tuple(fields["path"])
        return cls(**fields)


@dataclass(frozen=True)
class Transfer:
    sender: int
    receiver: int
    packet: Packet
    transmitted: bool


@dataclass
class Message:
    destination: int
    text: str
    retries: int = 0


@dataclass
class Discovery:
    messages: list[int]
    broadcast_id: int = 0
    deadline: int = 0
    attempts: int = 0


class Node:
    def __init__(self, identifier: int, udp: socket.socket, log: Callable[[str], None] = print):
        self.id = identifier
        self.udp = udp
        self.endpoint = udp.getsockname()
        self.log = log
        self.cache: dict[int, tuple[int, ...]] = {}
        self.seen_requests: set[tuple[int, int]] = set()
        self.outbox: list[tuple[Optional[int], Packet]] = []
        self.messages: dict[int, Message] = {}
        self.discoveries: dict[int, Discovery] = {}
        self.delivered: dict[tuple[int, int], Packet] = {}
        self.next_broadcast_id = 1

    def submit(self, destination: int, message_id: int, text: str, step: int) -> None:
        self.log(f"  Узел {self.id}: новое сообщение DATA #{message_id} для узла {destination}.")
        self.messages[message_id] = Message(destination, text)
        self._send_or_discover(message_id, step)

    def _send_or_discover(self, message_id: int, step: int) -> None:
        message = self.messages[message_id]
        route = self.cache.get(message.destination)
        if route:
            self.log(f"  Узел {self.id}: DATA #{message_id} по кэшу {route_text(route)}.")
            packet = Packet(
                "DATA", self.id, message.destination, route[1:-1], len(route) - 1,
                message_id=message_id, text=message.text,
            )
            self.outbox.append((route[1], packet))
            return

        discovery = self.discoveries.get(message.destination)
        if discovery is None:
            discovery = Discovery([message_id])
            self.discoveries[message.destination] = discovery
            self._request_route(message.destination, discovery, step)
        else:
            discovery.messages.append(message_id)

    def _request_route(self, destination: int, discovery: Discovery, step: int) -> None:
        discovery.broadcast_id = self.next_broadcast_id
        discovery.attempts += 1
        discovery.deadline = step + DISCOVERY_TIMEOUT
        self.next_broadcast_id += 1
        self.outbox.append((None, Packet(
            "RREQ", self.id, destination, broadcast_id=discovery.broadcast_id,
        )))
        self.log(f"  Узел {self.id}: поиск маршрута к {destination}, RREQ #{discovery.broadcast_id}.")

    def check_timeouts(self, step: int) -> None:
        for destination, discovery in list(self.discoveries.items()):
            if step < discovery.deadline:
                continue
            self.log(f"  Узел {self.id}: истекло ожидание RREP #{discovery.broadcast_id}.")
            if discovery.attempts < MAX_DISCOVERY_ATTEMPTS:
                self._request_route(destination, discovery, step)
            else:
                del self.discoveries[destination]
                self.log(f"  Узел {self.id}: к узлу {destination} не найден маршрут.")

    def receive(self, packet: Packet, step: int) -> None:
        if packet.kind == "RREQ":
            self._receive_request(packet)
        elif packet.kind == "RREP":
            self._receive_reply(packet, step)
        elif packet.kind == "DATA":
            self._receive_data(packet)
        elif packet.kind == "RERR":
            self._receive_error(packet, step)

    def _receive_request(self, packet: Packet) -> None:
        prefix = (packet.source_id, *packet.path)
        assert packet.broadcast_id is not None
        request_key = (packet.source_id, packet.broadcast_id)
        if self.id in prefix or request_key in self.seen_requests:
            self.log(f"  Узел {self.id}: повтор RREQ #{packet.broadcast_id} отброшен.")
            return
        self.seen_requests.add(request_key)

        tail = self.cache.get(packet.destination_id)
        if self.id == packet.destination_id:
            tail = (self.id,)
        if tail and set(prefix).isdisjoint(tail):
            route = prefix + tail
            reply = replace(packet, kind="RREP", path=route[1:-1], hop_count=len(route) - 1)
            origin = "получатель" if self.id == packet.destination_id else "кэш"
            self.log(f"  Узел {self.id}: сформирован RREP #{packet.broadcast_id} ({origin}).")
            self.outbox.append((prefix[-1], reply))
            return

        forwarded = replace(packet, path=(*packet.path, self.id), hop_count=packet.hop_count + 1)
        self.outbox.append((None, forwarded))

    def _receive_reply(self, packet: Packet, step: int) -> None:
        route = packet.route
        index = route.index(self.id)
        if index:
            self.cache[packet.destination_id] = route[index:]
            self.outbox.append((route[index - 1], packet))
            return

        discovery = self.discoveries.get(packet.destination_id)
        if discovery is None or discovery.broadcast_id != packet.broadcast_id:
            self.log(f"  Узел {self.id}: запоздалый RREP #{packet.broadcast_id} отброшен.")
            return
        self.cache[packet.destination_id] = route
        del self.discoveries[packet.destination_id]
        self.log(f"  Узел {self.id}: RREP #{packet.broadcast_id} принят, найден маршрут "
                 f"{route_text(route)}, число прыжков: {packet.hop_count}.")
        for message_id in discovery.messages:
            self._send_or_discover(message_id, step)

    def _receive_data(self, packet: Packet) -> None:
        route = packet.route
        if self.id != packet.destination_id:
            self.outbox.append((route[route.index(self.id) + 1], packet))
            return
        assert packet.message_id is not None
        key = (packet.source_id, packet.message_id)
        if key not in self.delivered:
            self.delivered[key] = packet
            self.log(f"  Узел {self.id}: доставлено DATA #{packet.message_id} "
                     f"«{packet.text}», число прыжков: {packet.hop_count}.")

    def link_failed(self, neighbor: int, packet: Packet, step: int) -> None:
        if packet.kind != "DATA":
            self._forget_link(self.id, neighbor)
            return
        broken_hop = packet.route.index(self.id) + 1
        error = replace(packet, kind="RERR", hop_count=-broken_hop, text=None)
        self.log(f"  Узел {self.id}: сформирован RERR, не пройден прыжок {broken_hop}.")
        self._receive_error(error, step)

    def _receive_error(self, packet: Packet, step: int) -> None:
        route = packet.route
        index = -packet.hop_count - 1
        broken_link = route[index:index + 2]
        self._forget_link(*broken_link)
        if self.id != packet.source_id:
            self.outbox.append((route[route.index(self.id) - 1], packet))
            return
        self.log(f"  Узел {self.id}: принят RERR по DATA #{packet.message_id}, "
                 f"разрыв {broken_link[0]}–{broken_link[1]}.")
        assert packet.message_id is not None
        message = self.messages[packet.message_id]
        if message.retries < MAX_DATA_RETRIES:
            message.retries += 1
            self._send_or_discover(packet.message_id, step)
        else:
            self.log(f"  Узел {self.id}: исчерпаны повторы DATA #{packet.message_id}.")

    def _forget_link(self, a: int, b: int) -> None:
        broken = {(a, b), (b, a)}
        for destination, route in list(self.cache.items()):
            if not broken.isdisjoint(zip(route, route[1:])):
                del self.cache[destination]
                self.log(f"  Узел {self.id}: маршрут {route_text(route)} удалён из кэша.")


def transmit_step(
    nodes: dict[int, Node],
    links: set[tuple[int, int]],
    step: int,
    log: Callable[[str], None] = print,
    observe: Optional[Callable[[Transfer], None]] = None,
) -> int:
    batch = []
    for sender in nodes.values():
        batch.extend((sender, receiver, packet) for receiver, packet in sender.outbox)
        sender.outbox.clear()

    inbox = []
    for sender, receiver, packet in batch:
        adjacent = {b if a == sender.id else a for a, b in links if sender.id in (a, b)}
        if receiver is None:
            visited = {packet.source_id, *packet.path}
            recipients = sorted(adjacent - visited)
            if not recipients:
                sender.log(f"  Узел {sender.id}: RREQ #{packet.broadcast_id}, нет новых соседей.")
        else:
            recipients = [receiver]

        for target in recipients:
            if target not in adjacent:
                log(f"  {sender.id} × {target}  {packet.kind}: канал недоступен.")
                if observe is not None:
                    observe(Transfer(sender.id, target, packet, transmitted=False))
                sender.link_failed(target, packet, step)
                continue
            peer = nodes[target]
            sender.udp.sendto(packet.encode(), peer.endpoint)
            wire, address = peer.udp.recvfrom(65535)
            if address != sender.endpoint:
                raise OSError("Получена UDP-датаграмма от неизвестного отправителя.")
            received = Packet.decode(wire)
            log(f"  {sender.id} → {target}  {wire.decode('utf-8')}")
            if observe is not None:
                observe(Transfer(sender.id, target, received, transmitted=True))
            inbox.append((peer, received))

    # Обработка пакетов порождает передачи следующего шага.
    for peer, packet in inbox:
        peer.receive(packet, step)
    return len(inbox)


def show_links(links: set[tuple[int, int]]) -> str:
    return ", ".join(f"{a}–{b}" for a, b in sorted(links)) or "—"


class Simulation:
    """Один запуск модели, который можно продвигать по одному шагу."""

    def __init__(self, log: Callable[[str], None]):
        self.log = log
        self.step_number = 0
        self.positions = positions_at(1)
        self.links = radio_links(self.positions)
        self.added_links: set[tuple[int, int]] = set()
        self.removed_links: set[tuple[int, int]] = set()
        self.transfers: list[Transfer] = []
        self.notes: list[str] = []
        self.datagrams = 0
        self.nodes: dict[int, Node] = {}
        with ExitStack() as sockets:
            for identifier in INITIAL_POSITIONS:
                udp = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                udp.bind(("127.0.0.1", 0))
                udp.settimeout(1.0)
                self.nodes[identifier] = Node(identifier, udp, self._note)
            self._sockets = sockets.pop_all()

    def __enter__(self) -> Simulation:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        self._sockets.close()

    @property
    def delivered(self) -> dict[tuple[int, int], Packet]:
        return self.nodes[DESTINATION].delivered

    @property
    def route(self) -> tuple[int, ...]:
        return self.nodes[SOURCE].cache.get(DESTINATION, ())

    @property
    def finished(self) -> bool:
        return len(self.delivered) == len(DEMO_MESSAGES) or self.step_number >= MAX_STEPS

    def _note(self, text: str) -> None:
        self.notes.append(text.strip())
        self.log(text)

    def advance(self) -> None:
        if self.finished:
            return
        self.step_number += 1
        step = self.step_number
        self.transfers.clear()
        self.notes.clear()
        self.added_links.clear()
        self.removed_links.clear()
        self.log(f"\nШаг {step:02}")

        if (step - 1) % STEPS_PER_POSITION == 0:
            self.positions = positions_at(step)
            new_links = radio_links(self.positions)
            self.log("  Координаты: " + ", ".join(f"{n}={xy}" for n, xy in self.positions.items()))
            self.log(f"  Каналы: {show_links(new_links)}.")
            if step > 1:
                self.added_links = new_links - self.links
                self.removed_links = self.links - new_links
                self.log(f"  Появились: {show_links(self.added_links)}. "
                         f"Исчезли: {show_links(self.removed_links)}.")
            self.links = new_links
        if step in DEMO_MESSAGES:
            message_id, body = DEMO_MESSAGES[step]
            self.nodes[SOURCE].submit(DESTINATION, message_id, body, step)
        for node in self.nodes.values():
            node.check_timeouts(step)
        self.datagrams += transmit_step(self.nodes, self.links, step, self.log, self.transfers.append)


def run_demo() -> int:
    with Simulation(print) as session:
        print(f"DSR MANET: {len(session.nodes)} узлов, UDP 127.0.0.1, порты выделены ОС.")
        while not session.finished:
            session.advance()

        print(f"\nДоставлено сообщений: {len(session.delivered)}/{len(DEMO_MESSAGES)}.")
        for (_, message_id), packet in sorted(session.delivered.items()):
            print(f"DATA #{message_id}: {route_text(packet.route)}, "
                  f"число прыжков: {packet.hop_count}.")
        print(f"Через UDP передано и принято датаграмм: {session.datagrams}.")
        return 0 if len(session.delivered) == len(DEMO_MESSAGES) else 1


if __name__ == "__main__":
    try:
        sys.exit(run_demo())
    except OSError as error:
        print(f"Ошибка UDP: {error}", file=sys.stderr)
        sys.exit(2)
