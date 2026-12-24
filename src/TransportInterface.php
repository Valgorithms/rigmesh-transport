<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;

interface TransportInterface
{
    public function name(): string;

    public function linkInfo(): LinkInfo;

    /**
     * @return PromiseInterface<Frame>
     */
    public function sendFrame(Frame $frame): PromiseInterface;

    public function close(): void;
}
