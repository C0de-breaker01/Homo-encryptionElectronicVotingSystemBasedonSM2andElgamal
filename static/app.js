//  投票页面JS
document.addEventListener('DOMContentLoaded', function() {
  var voteForm = document.getElementById('voteForm');
  if (voteForm) {
    var selected = null;
    var cardYes = document.getElementById('cardYes');
    var cardNo = document.getElementById('cardNo');
    var voteInput = document.getElementById('voteInput');
    var submitBtn = document.getElementById('submitBtn');

    window.selectVote = function(val) {
      selected = val;
      if (cardYes) cardYes.classList.toggle('selected-yes', val === 1);
      if (cardNo) cardNo.classList.toggle('selected-no', val === 0);
      if (voteInput) voteInput.value = val;
      if (submitBtn) submitBtn.disabled = false;
    };

    voteForm.addEventListener('submit', function(e) {
      if (selected === null) { e.preventDefault(); return; }
      if (!confirm('确认提交投票？提交后不可修改。')) e.preventDefault();
    });
  }

  // 关闭投票确认
  document.querySelectorAll('.close-btn').forEach(function(btn) {
    btn.addEventListener('click', function(e) {
      if (!confirm('确认关闭投票「' + this.dataset.title + '」？')) e.preventDefault();
    });
  });

  // 移除参与者确认
  document.querySelectorAll('.remove-form').forEach(function(form) {
    form.addEventListener('submit', function(e) {
      var username = this.parentElement.querySelector('span').textContent;
      if (!confirm('移除 ' + username + '？')) e.preventDefault();
    });
  });
});