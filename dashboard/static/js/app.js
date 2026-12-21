document.addEventListener("DOMContentLoaded",()=>{
 const input=document.getElementById("search"),table=document.getElementById("records");
 if(input&&table) input.addEventListener("input",()=>{const q=input.value.toLowerCase();table.querySelectorAll("tr:not(:first-child)").forEach(r=>r.style.display=r.innerText.toLowerCase().includes(q)?"":"none");});
});
