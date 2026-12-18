// The slow motion of the landing page: twinkling stars and a rolling grid, see landing.css.
//
// CSS animations would be simpler, but while one runs, browsers draw a new frame for every refresh of the display, even if nothing
// changes. A frame of this page takes a lot of the GPU. So this script animates a star only while it flashes, and moves the grid by a
// fraction of a pixel twice a second. In between, the browser has nothing to draw.
(() => {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    // Each star flashes once per period. Per star: the period, the time of its first flash, and how long a flash takes, in seconds.
    const stars = [
        [13.7, 12.8, 0.55], [21.9, 3.7, 0.88], [33.4, 30.6, 1.34], [47.6, 30.8, 1.9],
        [58.3, 14.2, 2.33], [26.8, 6.4, 1.07], [39.2, 14, 1.57], [17.5, 0.4, 0.7],
    ];
    stars.forEach(([period, first, duration], i) => {
        const copies = document.querySelectorAll(`.ws-star-${i + 1}`);
        const flash = () => copies.forEach(star => star.animate([{opacity: 0.18}, {opacity: 0.82}, {opacity: 0.18}], duration * 1000));
        setTimeout(() => {
            flash();
            setInterval(flash, period * 1000);
        }, first * 1000);
    });

    // The grid rolls by one row (2rem) a minute, in 120 steps of half a second. Only its own rule changes: Firefox repaints
    // the whole page when an inherited custom property changes, even where nothing uses it.
    const style = document.head.appendChild(document.createElement("style"));
    style.sheet.insertRule(".md-main::after, .ws-hero__panel::after {}");
    const grid = style.sheet.cssRules[0].style;
    let step = 0;
    setInterval(() => {
        step = (step + 1) % 120;
        grid.setProperty("background-position", `50% 0, 0 ${step / 60}rem`, "important"); // landing.css comes later
    }, 500);
})();
