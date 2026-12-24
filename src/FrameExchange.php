<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\Promise\PromiseInterface;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;

use function React\Promise\resolve;

/**
 * Helper for executing local/in-process frame exchange handlers.
 */
final class FrameExchange
{
    /**
     * @param callable(Frame): (Frame|PromiseInterface<Frame>) $handler
     * @return PromiseInterface<Frame>
     */
    public static function invoke(callable $handler, Frame $frame): PromiseInterface
    {
        $result = $handler($frame);

        return $result instanceof PromiseInterface ? $result : resolve($result);
    }
}
