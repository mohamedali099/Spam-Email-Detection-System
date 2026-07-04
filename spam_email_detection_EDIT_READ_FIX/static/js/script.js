function confirmDelete(){return confirm('Delete this record?');}
function setValue(id,value){const el=document.getElementById(id); if(el){el.value=value || '';}}
function editUser(id,name,email,role,status){
  setValue('user_id',id); setValue('user_full_name',name); setValue('user_email',email); setValue('user_password',''); setValue('user_role',role); setValue('user_status',status); setValue('user_action','update');
  const b=document.getElementById('user_submit'); if(b){b.textContent='Save Update';}
  document.getElementById('userForm')?.scrollIntoView({behavior:'smooth',block:'center'});
}
function resetUserForm(){
  setValue('user_id',''); setValue('user_full_name',''); setValue('user_email',''); setValue('user_password',''); setValue('user_role','user'); setValue('user_status','active'); setValue('user_action','add');
  const b=document.getElementById('user_submit'); if(b){b.textContent='Add User';}
}
function editKeyword(id,keyword,weight,category,status){
  setValue('keyword_id',id); setValue('keyword_text',keyword); setValue('keyword_weight',weight); setValue('keyword_category',category); setValue('keyword_status',status); setValue('keyword_action','update');
  const b=document.getElementById('keyword_submit'); if(b){b.textContent='Save Update';}
  document.getElementById('keywordForm')?.scrollIntoView({behavior:'smooth',block:'center'});
}
function resetKeywordForm(){
  setValue('keyword_id',''); setValue('keyword_text',''); setValue('keyword_weight','8'); setValue('keyword_category','General'); setValue('keyword_status','active'); setValue('keyword_action','add');
  const b=document.getElementById('keyword_submit'); if(b){b.textContent='Add Keyword';}
}
