// Stands for a real tag. It leaves a cookie, so that clearing on withdrawal can be seen.
window.demoRan = window.demoRan || {};
window.demoRan.essential = true;
document.cookie = 'demo_essential=1; path=/; SameSite=Lax';
document.dispatchEvent(new Event('demo:ran'));
