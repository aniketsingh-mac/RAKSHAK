// Minimal JS for interactivity (animations)
document.addEventListener('DOMContentLoaded', function(){
  const inputs = document.querySelectorAll('input[type="text"], input[type="url"], input[type="password"]');
  inputs.forEach(i=>{
    i.addEventListener('focus', ()=> i.style.boxShadow = '0 4px 18px rgba(0,0,0,0.5)');
    i.addEventListener('blur', ()=> i.style.boxShadow = 'none');
  });
});
