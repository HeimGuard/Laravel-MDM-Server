<?php

namespace App\Services;

use Illuminate\View\ComponentAttributeBag;

/** What the anonymous Blade components (resources/views/components) work out from their props: the templates only print it. */
class ComponentService
{
    /**
     * The button: its tag, attributes and inner HTML (the label, the icon or the spinner in the place of the icon).
     *
     * @return array{tag: string, attrs: ComponentAttributeBag, content: string}
     */
    public static function button(ComponentAttributeBag $attributes, string $label, ?string $icon, string $variant, ?string $tone, bool $compact, ?string $loading, bool $busy, ?string $href): array
    {
        $gap = $label === '' ? '' : ($compact ? ' me-sm-1' : ' me-1');
        $iconClass = $icon ? e($icon).$gap.($tone ? ' text-'.e($tone) : '') : null;
        $spinner = 'spinner-border spinner-border-sm'.$gap;
        $attrs = $attributes->class(['btn btn-sm btn-'.$variant]);
        $attrs = $href ? $attrs->merge(['href' => $href]) : $attrs->merge(['type' => 'button']);
        if ($compact && ! $attrs->has('aria-label') && $attrs->has('title')) {
            // The title is escaped already, so it is not escaped again.
            $attrs = $attrs->merge(['aria-label' => $attrs->get('title')], false);
        }
        $content = match (true) {
            $busy => '<span aria-hidden="true" class="'.$spinner.'"></span>',
            $icon && $loading => '<i class="'.$iconClass.'" wire:loading.remove wire:target="'.e($loading).'"></i><span aria-hidden="true" class="'.$spinner.'" wire:loading wire:target="'.e($loading).'"></span>',
            (bool) $icon => '<i class="'.$iconClass.'"></i>',
            default => '',
        };
        $content .= $compact && $label !== '' ? '<span class="d-none d-sm-inline">'.$label.'</span>' : $label;

        return ['tag' => $href ? 'a' : 'button', 'attrs' => $attrs, 'content' => $content];
    }

    /** The mark (spinner or icon) and the text of a status label, in the HTML they are printed as. */
    public static function statusLabel(?string $icon, bool $spinner, bool $compact, string $label): string
    {
        $gap = $compact ? '' : ' me-1';
        $mark = match (true) {
            $spinner => '<span aria-hidden="true" class="spinner-border spinner-border-sm'.$gap.'"></span>',
            (bool) $icon => '<i class="'.e($icon).$gap.'"></i>',
            default => '',
        };

        return $mark.($compact ? '<span class="d-none d-sm-inline ms-1">'.$label.'</span>' : $label);
    }

    /** The attributes of the search field (the values are escaped already, so merge() does not escape them again). */
    public static function searchInput(ComponentAttributeBag $attributes, ?string $width): array
    {
        $placeholder = $attributes->get('placeholder', e(__('Search')));
        $defaults = ['type' => 'search', 'placeholder' => $placeholder, 'aria-label' => $attributes->get('aria-label', $placeholder)];
        if ($width) {
            $defaults['style'] = 'max-width: '.$width.';';
        }

        return $defaults;
    }

    /**
     * The geometry of a metric chart (viewBox 300 x 100): the line segments of the values (a null value ends a segment), the
     * position of a point and the labels of the grid.
     *
     * @return array{count: int, segments: array, x: \Closure, gridLabel: \Closure, max: float}
     */
    public static function metricChart(array $values, float $max, string $unit): array
    {
        // Values from 0 to $max; null means no data for that point.
        $max = max($max, 0.001);
        $count = max(count($values), 2);
        $x = fn ($i) => round($i / ($count - 1) * 300, 2);
        $y = fn ($v) => round(100 - max(0, min(100, $v / $max * 100)), 2);
        $segments = [];
        $run = [];
        foreach ($values as $i => $value) {
            if ($value === null) {
                if ($run) {
                    $segments[] = $run;
                }
                $run = [];

                continue;
            }
            $run[] = [$x($i), $y($value)];
        }
        if ($run) {
            $segments[] = $run;
        }

        return [
            'count' => $count,
            'segments' => $segments,
            'x' => $x,
            'max' => $max,
            'gridLabel' => function ($grid) use ($max, $unit) {
                $value = number_format($max * $grid / 100, $max >= 20 ? 0 : 1, '.', '');
                $value = str_contains($value, '.') ? rtrim(rtrim($value, '0'), '.') : $value;

                return $value.($unit === '%' ? '%' : ' '.$unit);
            },
        ];
    }
}
