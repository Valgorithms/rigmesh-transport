<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;

/**
 * Zero-network in-process transport.
 */
final class LocalTransport implements TransportInterface
{
    /** @var callable(Frame): (Frame|PromiseInterface<Frame>) */
    private $handler;

    /**
     * @param callable(Frame): (Frame|PromiseInterface<Frame>) $handler
     */
    public function __construct(
        callable $handler,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly Provenance $provenance = Provenance::Measured,
    ) {
        $this->handler = $handler;
    }

    public function name(): string
    {
        return 'local';
    }

    public function linkInfo(): LinkInfo
    {
        return new LinkInfo(
            kind: 'local',
            provenance: $this->provenance,
            osEnv: $this->osEnv,
            label: 'in-process',
        );
    }

    public function sendFrame(Frame $frame): PromiseInterface
    {
        return FrameExchange::invoke($this->handler, $frame);
    }

    public function close(): void
    {
    }
}
