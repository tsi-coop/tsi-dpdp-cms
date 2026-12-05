// Stands for a real tag. It leaves a cookie, so that clearing on withdrawal can be seen.
window.demoRan = window.demoRan || {};
window.demoRan.marketing = true;
document.cookie = 'demo_marketing=1; path=/; SameSite=Lax';
document.dispatchEvent(new Event('demo:ran'));
